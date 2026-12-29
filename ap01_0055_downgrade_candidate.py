#!/usr/bin/env python3
"""AP01 原厂 0055 -> 0031 候选降级脚本（离线审查版，默认硬锁禁止硬件写入）。

重要边界：脚本在主机侧没有 Flash 回读 RPC 能力。HTTPS 发送完成只代表字节交付给设备网络栈，
不代表镜像已写入 Flash。本地文件哈希/CRC 只证明 Mac 上的镜像身份，不证明真机槽内容或可启动性。

设计依据（静态反汇编推断，未经本机真机 Flash 回读证实，见同目录研究报告）：
  - miIO.ota 按代码路径写 ro.boot.update_slot（非当前槽 /dev/fwX，7 MiB 容量，>尺寸拒绝）*。
  - arch_ota 写入器在 4(s1)==1 时把首字节取反写入，正常收尾条件分支再取反还原。
  - miIO.recovery {'module':'app'} 由设备固件自身扫描 update_slot 分区尾标/长度/恢复 CRC32，
    通过后 boardctl(0xff13, 0) 修改 BFPT age 并重启 *（CRC 门禁由设备固件执行，非脚本验证）。
  - 静态推断该恢复路径不擦写当前活动槽 fw1，但此点未能在真机 Flash 层面核实，不能当作安全保证。

相对社区 workbench 脚本的安全修正：
  1. ALLOW_HARDWARE_WRITE = False 硬锁；未手动改为 True 时，任何 --execute-once 均在联网前拒绝。
  2. 目标身份锁定为 0055（DID、型号、hw_ver、云端 localip 与配置 IP 一致），绝不套 0041。
  3. 分级处理写回执：ota.downgrade 必须明确收到 ['ok']（ACCEPTED）才继续，否则立即停止、绝不发
     miIO.ota；miIO.ota 被明确拒绝（REJECTED）也立即停止，不发 miIO.recovery；只有网络超时/异常
     （UNKNOWN）才在绝不重发的前提下继续只读观察是否开始下载。
  4. miIO.recovery 回执非 ok / 超时 / 异常一律只发一次、绝不重发；观察满整个只读窗口（不提前
     因 0055 idle 标 SAFE 而早退关服务），0031 需连续两次读询确认。
  5. 自包含 HTTPS 服务：TLSv1_2 限定 ECDHE-RSA-AES128-GCM-SHA256、4KB TLS record 分块、HTTP/1.1
     keep-alive、CN/SAN=iot-ota-cdn.io.mi.com、仅允许目标屏幕 IP 与本机访问。
  6. 事务日志 'x' 独占创建（存在即拒绝），每次写命令前先写 dispatch_intent 并 fsync，全程每
     个写方法最多 1 次（总计最多 3 次），绝不自动重启或自动回切。

用法：
  离线自检计划（默认，零网络副作用）：
    python ap01_0055_downgrade_candidate.py
  显式查看硬锁拦截（不会联网）：
    python ap01_0055_downgrade_candidate.py --execute-once
"""
from __future__ import annotations

import argparse
import hashlib
import http.client
import ipaddress
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import ssl
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# ============================================================================
# 硬编码安全门：未经过人工逐行审查并明确决定承担风险前，必须保持 False。
# 本次经用户明确知情确认的受监督单次执行临时置 True；运行结束后恢复 False。
# ============================================================================
ALLOW_HARDWARE_WRITE = False

ROOT = Path(__file__).resolve().parent
STOCK_0031 = ROOT / "bins" / "ap01-1.0.2_0031.bin"
TRANSPORT_0031 = ROOT / "build" / "0031-preinverted-LOCAL-ONLY-DO-NOT-FLASH.bin"
DEFAULT_JOURNAL_DIR = ROOT / "run-0055-candidate"

MODEL = "njcuk.enstor.ap01"
HW_VER = "BL618-BL4"
FW_FROM = "1.0.2_0055"
FW_TO = "1.0.2_0031"

STOCK_0031_SHA256 = "8a721fc8ef25458d415b2460e4a251e0503a82f7743fdff85b12612190e5c1cb"
WIRE_SHA256 = "828adbb3ba6087765e9888f40c42177104b4a327088d8e9a2847a35ee61b48de"
WIRE_MD5 = "5b6e53f94fd19b4d458785885620e412"
IMAGE_LEN = 6804520
SLOT_BYTES = 0x700000

OTA_URL_PATH = "/miio_fw/0031-preinverted.bin"
CERT_HOSTNAME = "iot-ota-cdn.io.mi.com"
TLS_RECORD_CHUNK = 4096
TLS_CIPHERS = "ECDHE-RSA-AES128-GCM-SHA256"

DOWNLOAD_TIMEOUT_S = 600
IDLE_HOLD_SECONDS = 30
POST_RECOVERY_TIMEOUT_S = 240
POLL_INTERVAL_S = 5

OUTCOME_OBSERVED_0031 = "VERSION_0031_OBSERVED_PHYSICAL_CHECK_REQUIRED"
OUTCOME_STOP_NO_STABLE_DOWNLOAD = "STOPPED_NO_STABLE_DOWNLOAD_NEVER_SENT_RECOVERY"
OUTCOME_STOP_DOWNGRADE_NOT_CONFIRMED = "STOP_OTA_DOWNGRADE_NOT_CONFIRMED_NO_OTA_SENT"
OUTCOME_STOP_OTA_REJECTED = "STOP_MIIO_OTA_EXPLICITLY_REJECTED_NO_RECOVERY_SENT"
OUTCOME_UNCONFIRMED_AFTER_RECOVERY = "UNCONFIRMED_AFTER_RECOVERY_NO_RETRY"
OUTCOME_STILL_0055_IDLE = "STILL_0055_IDLE_WINDOW_ELAPSED_UNVERIFIED_NO_SAFE_CLAIM"

# CLI 退出码语义：0 仅限离线计划或“只读观测到 0031”；所有停止/拒绝/未确认结局返回非 0。
EXIT_OBSERVED_0031 = 0
EXIT_OTHER_EXEC_RESULT = 20

RES_ACCEPTED = "ACCEPTED"
RES_REJECTED = "REJECTED"
RES_UNKNOWN = "UNKNOWN"
STILL_BUSY_GRACE_S = 180  # 下载超时但 OTA 仍忙或传输未结束时，保持服务的只读宽限秒数


class HardwareWriteLocked(RuntimeError):
    pass


class PreflightError(RuntimeError):
    pass


class ReadUnavailable(RuntimeError):
    """只读查询失败：绝不能触发任何新的写动作。"""


class OfflineSimulationClient:
    """仅用于离线 Mock 测试的客户端基类。真实云客户端绝不继承此类。

    当 ALLOW_HARDWARE_WRITE=False 时，核心状态机仅接受继承此基类且搭配 MemoryJournal 的实例。
    """

    def rpc(self, did, method, params):  # pragma: no cover - 仅由测试子类覆盖
        raise NotImplementedError("OfflineSimulationClient 子类必须在测试中覆盖 rpc()")


def _is_offline_simulation(client, journal) -> bool:
    return isinstance(client, OfflineSimulationClient) and isinstance(journal, MemoryJournal)


def exit_code_for_outcome(result: str) -> int:
    """只有只读观测到 0031 返回 0；其余停止/拒绝/未确认/未知结局全部返回非 0。"""
    return EXIT_OBSERVED_0031 if result == OUTCOME_OBSERVED_0031 else EXIT_OTHER_EXEC_RESULT


def sha256_hex(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def md5_hex(b: bytes) -> str:
    return hashlib.md5(b).hexdigest()


def validate_transport_files(stock_path: Path = STOCK_0031, wire_path: Path = TRANSPORT_0031) -> bytes:
    if not stock_path.is_file() or not wire_path.is_file():
        raise PreflightError("缺少本地原厂 0031 或预反转传输文件。")
    stock = stock_path.read_bytes()
    wire = wire_path.read_bytes()
    if len(stock) != IMAGE_LEN or len(wire) != IMAGE_LEN:
        raise PreflightError("固件长度不符。")
    if IMAGE_LEN > SLOT_BYTES:
        raise PreflightError("镜像超过 7 MiB 槽位容量。")
    if sha256_hex(stock) != STOCK_0031_SHA256:
        raise PreflightError("原厂 0031 SHA-256 不匹配。")
    if sha256_hex(wire) != WIRE_SHA256 or md5_hex(wire) != WIRE_MD5:
        raise PreflightError("预反转传输文件 SHA-256 / MD5 不匹配。")
    if not (wire[0] == (stock[0] ^ 0xFF) and wire[1:] == stock[1:]):
        raise PreflightError("传输文件与原厂 0031 的差异不止首字节。")
    return wire


def make_preinverted(stock_path: Path = STOCK_0031) -> bytes:
    stock = stock_path.read_bytes()
    if sha256_hex(stock) != STOCK_0031_SHA256:
        raise PreflightError("原厂 0031 哈希不符，拒绝生成预反转文件。")
    return bytes([stock[0] ^ 0xFF]) + stock[1:]


# ============================================================================
# 事务日志：白名单字段，禁止记录 token、bindkey、密码等敏感信息。
# ============================================================================

class JsonlJournal:
    def __init__(self, path: Path):
        self.path = path

    def create_exclusive(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        # 独占创建：若已有历史事务文件则拒绝，绝不删除重跑。
        with self.path.open("x", encoding="utf-8"):
            pass

    def record(self, event: str, **fields) -> None:
        clean = {}
        for k, v in fields.items():
            if k.lower() in {"token", "bindkey", "key", "pass_token", "user_id", "cookie", "password"}:
                continue
            if isinstance(v, (str, int, float, bool)) or v is None:
                clean[k] = v
            else:
                clean[k] = type(v).__name__
        line = json.dumps({"at": time.time(), "event": event, **clean}, ensure_ascii=False) + "\n"
        with self.path.open("a", encoding="utf-8") as f:
            f.write(line)
            f.flush()
            os.fsync(f.fileno())


class MemoryJournal:
    """离线 Mock 测试用。"""

    def __init__(self, exists: bool = False):
        self.events: list[tuple[str, dict]] = []
        self.exists = exists

    def create_exclusive(self) -> None:
        if self.exists:
            raise PreflightError("事务日志已存在：禁止重跑或覆盖。")
        self.exists = True

    def record(self, event: str, **fields) -> None:
        self.events.append((event, fields))

    def names(self) -> list[str]:
        return [e for e, _ in self.events]


# ============================================================================
# 自包含 HTTPS 固件服务（默认离线测试时可绑 127.0.0.1 随机端口）。
# ============================================================================

class LocalOtaHttpsServer:
    def __init__(self, wire_bytes: bytes, bind_ip: str, port: int = 443,
                 allowed_client_ips: set[str] | None = None, work_dir: Path | None = None,
                 device_ip: str | None = None, listen_ip: str = "0.0.0.0"):
        self.wire = bytes(wire_bytes)
        self.bind_ip = bind_ip
        self.port = port
        self.allowed_client_ips = set(allowed_client_ips or set())
        self.device_ip = device_ip
        self.listen_ip = listen_ip  # 通配监听兼容沙箱/本机策略；广告 URL 仍用 self.bind_ip
        self.work_dir = work_dir or (ROOT / "run-0055-candidate" / "tls")
        self.complete_sends = 0
        self.complete_lock = threading.Lock()
        self.abort_count = 0
        self.active_transfers = 0  # 正在进行的响应流数：大于 0 时不应关闭服务
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    def _ensure_cert(self) -> tuple[Path, Path]:
        self.work_dir.mkdir(parents=True, exist_ok=True)
        cert = self.work_dir / "ota-cdn.crt"
        key = self.work_dir / "ota-cdn.key"
        if cert.is_file() and key.is_file():
            return cert, key
        openssl_bin = shutil.which("openssl") or "/usr/bin/openssl"
        if not Path(openssl_bin).is_file():
            raise PreflightError("未找到 openssl 可执行文件，无法生成本地临时自签名证书。")
        subprocess.run(
            [
                openssl_bin, "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                "-keyout", str(key), "-out", str(cert), "-days", "365",
                "-subj", f"/CN={CERT_HOSTNAME}",
                "-addext", f"subjectAltName=DNS:{CERT_HOSTNAME}",
                "-set_serial", str(secrets.randbelow(10**12) + 1),
            ],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        os.chmod(key, 0o600)
        return cert, key

    def start(self) -> None:
        wire = self.wire
        outer = self

        class Handler(BaseHTTPRequestHandler):
            server_version = "OTACDN/1.1"
            protocol_version = "HTTP/1.1"  # 实测 HTTP/1.0 会被设备记为 ota_error

            def do_GET(self):  # noqa: N802
                peer_ip = self.client_address[0]
                path = self.path.split("?", 1)[0]
                if peer_ip not in outer.allowed_client_ips:
                    self.send_error(403)
                    self.close_connection = True
                    return
                if path != OTA_URL_PATH:
                    self.send_error(404)
                    self.close_connection = True
                    return
                self.send_response(200)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Content-Length", str(len(wire)))
                self.send_header("Connection", "keep-alive")
                self.end_headers()
                sent = 0
                with outer.complete_lock:
                    outer.active_transfers += 1
                try:
                    # 4096B 分块写：避免 OpenSSL 产生 16KB record 触发设备 mbedTLS INVALID_RECORD(-0x7100)
                    for off in range(0, len(wire), TLS_RECORD_CHUNK):
                        self.wfile.write(wire[off:off + TLS_RECORD_CHUNK])
                        self.wfile.flush()
                        sent += min(TLS_RECORD_CHUNK, len(wire) - off)
                except (OSError, ssl.SSLError):
                    with outer.complete_lock:
                        outer.abort_count += 1
                    self.close_connection = True
                    return
                finally:
                    with outer.complete_lock:
                        outer.active_transfers -= 1
                # 注意：sent == len(wire) 仅代表 HTTPS/TCP 字节已交付，不代表已写入 Flash。
                # 只有来自目标设备 IP 的完整下载才计入 complete_sends；本机自测绝不污染计数。
                if sent == len(wire) and (outer.device_ip is None or peer_ip == outer.device_ip):
                    with outer.complete_lock:
                        outer.complete_sends += 1

            def log_message(self, fmt, *args):
                return  # 静默，不写请求头（防敏感信息外泄）

        cert, key = self._ensure_cert()
        self._server = ThreadingHTTPServer((self.listen_ip, self.port), Handler)
        self._server.daemon_threads = True
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1_2
        ctx.set_ciphers(TLS_CIPHERS)
        ctx.load_cert_chain(str(cert), str(key))
        self._server.socket = ctx.wrap_socket(self._server.socket, server_side=True)
        self.port = self._server.server_address[1]
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

    def fetch_self_test(self) -> bytes:
        """本机自测下载（必须来自允许的客户端 IP）；不会增加目标设备下载计数。"""
        ctx = ssl._create_unverified_context()
        ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1_2
        ctx.set_ciphers(TLS_CIPHERS)
        conn = http.client.HTTPSConnection(self.bind_ip, self.port, context=ctx, timeout=60)
        try:
            conn.request("GET", OTA_URL_PATH)
            resp = conn.getresponse()
            body = resp.read()
            if resp.status != 200 or body != self.wire:
                raise PreflightError("本地 HTTPS 自测下载内容不一致。")
            return body
        finally:
            conn.close()

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
        if self._thread is not None:
            self._thread.join(timeout=2)


# ============================================================================
# 候选流程核心：client 只需实现 .rpc(did, method, params)（测试用 Mock，执行用懒加载云客户端）。
# ============================================================================

class CandidateFlow:
    def __init__(self, *, did: str, device_ip: str, client, journal: JsonlJournal | MemoryJournal,
                 server_factory=None, poll_interval_s: float = POLL_INTERVAL_S,
                 download_timeout_s: float = DOWNLOAD_TIMEOUT_S,
                 post_recovery_timeout_s: float = POST_RECOVERY_TIMEOUT_S,
                 idle_hold_s: float = IDLE_HOLD_SECONDS,
                 sleep_fn=time.sleep, monotonic_fn=time.monotonic, bind_ip: str = ""):
        self.did = str(did)
        self.device_ip = str(device_ip)
        self.bind_ip = bind_ip
        self.client = client
        self.journal = journal
        self.server_factory = server_factory or self._default_server_factory
        self.poll_interval_s = poll_interval_s
        self.download_timeout_s = download_timeout_s
        self.post_recovery_timeout_s = post_recovery_timeout_s
        self.idle_hold_s = idle_hold_s
        self.sleep = sleep_fn
        self.monotonic = monotonic_fn
        self._sent_methods: set[str] = set()
        self._last_life = None

    def _assert_write_permitted(self) -> None:
        """核心层硬锁：run() 入口和每次 _mutate_once() 写前都必须自检，不只靠外层入口。"""
        if ALLOW_HARDWARE_WRITE:
            return
        if _is_offline_simulation(self.client, self.journal):
            return
        raise HardwareWriteLocked(
            "核心状态机硬锁拒绝：ALLOW_HARDWARE_WRITE=False 且未使用 OfflineSimulationClient+MemoryJournal。"
        )

    def _default_server_factory(self, wire: bytes, bind_ip: str):
        return LocalOtaHttpsServer(wire, bind_ip, port=443,
                                   allowed_client_ips={bind_ip, self.device_ip},
                                   device_ip=self.device_ip, listen_ip="0.0.0.0")

    def require_unlocked(self) -> None:
        if not ALLOW_HARDWARE_WRITE:
            raise HardwareWriteLocked(
                "硬锁 ALLOW_HARDWARE_WRITE=False：禁止任何硬件写入/网络下发。"
            )
        if not self.did.isdigit() or self.did in {"1234567890", "0987654321"}:
            raise PreflightError("DID 为空、非纯数字或为示例值。")
        ipaddress.ip_address(self.device_ip)

    @staticmethod
    def _is_ok_reply(resp: dict) -> bool:
        return isinstance(resp, dict) and resp.get("code") == 0 and resp.get("result") == ["ok"]

    def read_state(self) -> tuple[str, bool]:
        try:
            info = self.client.rpc(self.did, "miIO.info", [])
            ota = self.client.rpc(self.did, "miIO.get_ota_state", [])
        except Exception as exc:
            raise ReadUnavailable(type(exc).__name__) from None
        if not isinstance(info, dict) or not isinstance(ota, dict):
            raise ReadUnavailable("non-dict reply")
        if info.get("code") != 0 or ota.get("code") != 0:
            raise ReadUnavailable(f"rpc code {info.get('code')}/{ota.get('code')}")
        ir = info.get("result")
        if not isinstance(ir, dict):
            raise ReadUnavailable("info result not dict")
        if ir.get("model") != MODEL or ir.get("hw_ver") != HW_VER:
            raise PreflightError("设备型号或硬件版本改变，立即停止一切写动作。")
        self._last_life = ir.get("life") if isinstance(ir.get("life"), (int, float)) else None
        return str(ir.get("fw_ver")), ota.get("result") == ["idle"]

    def _safe_progress_summary(self) -> str:
        """只读获取 miIO.get_ota_progress 并摘要；查询失败不影响只读观察主流程。"""
        try:
            resp = self.client.rpc(self.did, "miIO.get_ota_progress", [])
            res = resp.get("result") if isinstance(resp, dict) else None
            # 仅保留数字/短文本，过滤一切可能的大字段或敏感字段
            if isinstance(res, list):
                vals = [x for x in res if isinstance(x, (int, float))]
                return "nums:" + ",".join(str(int(v)) for v in vals[:4]) if vals else "other"
            if isinstance(res, (int, float)):
                return f"num:{int(res)}"
            return f"type:{type(res).__name__}"
        except Exception:
            return "unavailable"

    def check_cloud_identity(self, device_list: list[dict]) -> str:
        """校验云端设备归属并返回路由选出的本机局域网 IP。"""
        mine = [d for d in device_list if isinstance(d, dict) and str(d.get("did")) == self.did]
        if len(mine) != 1:
            raise PreflightError("目标 DID 在账号下不唯一或不存在。")
        d = mine[0]
        if d.get("model") != MODEL or d.get("isOnline") is not True:
            raise PreflightError("目标不在线或型号不匹配。")
        peer = str(d.get("localip") or "")
        try:
            peer_ip = ipaddress.ip_address(peer)
        except ValueError:
            raise PreflightError("云端 localip 不是合法 IP。") from None
        if str(peer_ip) != self.device_ip or not peer_ip.is_private:
            raise PreflightError(f"配置 IP ({self.device_ip}) 与云端 localip ({peer}) 不一致。")
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect((peer, 54321))  # 仅路由选择，不发送任何 UDP 数据
            bind = s.getsockname()[0]
        if not ipaddress.ip_address(bind).is_private or bind == peer:
            raise PreflightError("本机路由地址非法。")
        return bind

    def _mutate_once(self, method: str, params: dict) -> str:
        self._assert_write_permitted()  # 每次写前自检核心硬锁
        if method not in {"ota.downgrade", "miIO.ota", "miIO.recovery"}:
            raise PreflightError(f"禁止的方法：{method}")
        if method in self._sent_methods:
            raise PreflightError(f"方法 {method} 已发送过，禁止重发。")
        self._sent_methods.add(method)

        # 写前先落盘意图（fsync）
        self.journal.record("dispatch_intent", method=method)
        try:
            resp = self.client.rpc(self.did, method, params)
        except Exception as exc:
            # 网络超时/异常：请求可能已到达设备，绝不重发；返回 UNKNOWN 由调用方按方法策略处理。
            self.journal.record("dispatch_exception", method=method, error_type=type(exc).__name__)
            return RES_UNKNOWN

        code = resp.get("code") if isinstance(resp, dict) else None
        if self._is_ok_reply(resp):
            cls = RES_ACCEPTED
        elif isinstance(resp, dict) and isinstance(code, int):
            cls = RES_REJECTED  # 云端/设备明确返回了 RPC 错误码或非 ok 结果
        else:
            cls = RES_UNKNOWN
        self.journal.record(
            "dispatch_reply", method=method, accepted=(cls == RES_ACCEPTED),
            result_class=cls, code=code if isinstance(code, int) else None,
        )
        return cls

    def run(self, wire: bytes) -> str:
        """执行候选状态机。核心入口即自检硬锁，不只依赖 main()/execute_real_hardware()。"""
        self._assert_write_permitted()
        self.journal.create_exclusive()
        self.journal.record("begin", did_suffix=self.did[-2:], wire_sha256=WIRE_SHA256,
                            host_flash_readback=False)

        state = self.read_state()
        if state != (FW_FROM, True):
            raise PreflightError(f"初始状态不是 {FW_FROM} idle：{state}")

        server = self.server_factory(wire, self.bind_ip)
        server.start()
        try:
            server.fetch_self_test()
            self.journal.record("https_self_test_ok", complete_sends=server.complete_sends)

            # --- 第 1 条写：ota.downgrade ---
            if self.read_state() != (FW_FROM, True):
                raise PreflightError("ota.downgrade 前状态已变化，停止。")
            r1 = self._mutate_once("ota.downgrade", {"downgrade": 1})
            self.journal.record("after_ota_downgrade_result_class", result_class=r1)
            # 严格门禁：ota.downgrade 未明确 ACCEPTED 时绝不继续发 miIO.ota（修复 review #4）
            if r1 != RES_ACCEPTED:
                self.journal.record("abort_before_miio_ota", reason="ota_downgrade_not_confirmed", result_class=r1)
                return OUTCOME_STOP_DOWNGRADE_NOT_CONFIRMED

            # --- 第 2 条写：miIO.ota ---
            pre_ota_state = self.read_state()
            if pre_ota_state != (FW_FROM, True):
                self.journal.record("abort_before_miio_ota", reason="state_changed_after_downgrade")
                raise PreflightError(f"ota.downgrade 后状态异常 {pre_ota_state}，未发送固件。")
            r2 = self._mutate_once("miIO.ota", {
                "app_url": f"https://{self.bind_ip}{OTA_URL_PATH}",
                "file_md5": WIRE_MD5,
                "proc": "dnld install",
                "mode": "normal",
                "signed_file": True,
                "original_length": len(wire),
                "install": "1",
                "app_force": 1,
                "cert_verify": "optional",
            })
            self.journal.record("after_miio_ota_result_class", result_class=r2)
            # 明确拒绝（非网络超时）-> 绝不进入 miIO.recovery（修复 review #4）
            if r2 == RES_REJECTED:
                self.journal.record("abort_before_recovery_miio_ota_rejected")
                return OUTCOME_STOP_OTA_REJECTED
            # RES_UNKNOWN（超时/异常）：不重发 miIO.ota，保持服务并只读观察是否有下载活动

            # --- 下载阶段只读观察（无主机侧 Flash 回读，依赖设备端后续 CRC 扫描兜底） ---
            deadline = self.monotonic() + self.download_timeout_s
            grace_extended = False
            idle_since = None
            last_complete_sends = server.complete_sends
            last_idle = True
            obs_0031 = 0
            should_recover = False

            while True:
                now = self.monotonic()
                if now >= deadline:
                    active = getattr(server, "active_transfers", 0)
                    # 超时但设备 OTA 仍忙或仍有传输流时，保持服务给予一次只读宽限（修复 review #6）
                    if not grace_extended and (not last_idle or active > 0):
                        grace_extended = True
                        deadline = now + STILL_BUSY_GRACE_S
                        self.journal.record("download_grace_extended_server_kept_alive", grace_s=STILL_BUSY_GRACE_S)
                        continue
                    self.journal.record("stopped_no_stable_download", complete_sends=server.complete_sends,
                                        last_idle=last_idle, active_transfers=active)
                    break

                try:
                    ver, idle = self.read_state()
                    last_idle = idle
                    progress = self._safe_progress_summary()
                except ReadUnavailable:
                    self.journal.record("read_unavailable_in_download")
                    idle_since = None
                    obs_0031 = 0
                    self.sleep(self.poll_interval_s)
                    continue

                cs = server.complete_sends
                active = getattr(server, "active_transfers", 0)
                self.journal.record("transfer_observed", fw_ver=ver, idle=idle, complete_sends=cs,
                                    ota_progress=progress, life=self._last_life, active_transfers=active)

                if ver == FW_TO:
                    obs_0031 += 1
                    if obs_0031 >= 2:
                        self.journal.record("version_0031_observed_before_recovery_call_twice")
                        return OUTCOME_OBSERVED_0031
                else:
                    obs_0031 = 0
                    if ver != FW_FROM:
                        self.journal.record("unexpected_version_stop_writes", fw_ver=ver)
                        return OUTCOME_STOP_NO_STABLE_DOWNLOAD

                # 稳定窗口：cs 增长、非 idle 或仍有活动传输流都重置计时（修复 review #1/#6 的本地判断）
                if cs != last_complete_sends:
                    last_complete_sends = cs
                    idle_since = None
                if cs >= 1 and idle and active == 0:
                    if idle_since is None:
                        idle_since = now
                    elif now - idle_since >= self.idle_hold_s:
                        should_recover = True
                        break
                else:
                    idle_since = None
                self.sleep(self.poll_interval_s)

            if not should_recover:
                return OUTCOME_STOP_NO_STABLE_DOWNLOAD

            # --- 第 3 条写前最后只读确认 ---
            try:
                final_pre = self.read_state()
            except ReadUnavailable:
                self.journal.record("pre_recovery_read_unavailable_abort_recovery")
                return OUTCOME_STOP_NO_STABLE_DOWNLOAD
            if final_pre != (FW_FROM, True):
                self.journal.record("pre_recovery_state_changed_abort", state=final_pre)
                return OUTCOME_STOP_NO_STABLE_DOWNLOAD

            # 只发一次 miIO.recovery：任何回执都不重发（与 0041 真机 accepted=false 现象兼容）
            rec_class = self._mutate_once("miIO.recovery", {"module": "app"})
            self.journal.record("recovery_dispatched_no_retry", result_class=rec_class)

            # 观察满整个 post_recovery_timeout_s 窗口，绝不因短暂 0055 idle 提前返回并关闭服务（修复 review #5）
            post_deadline = self.monotonic() + self.post_recovery_timeout_s
            last_ver = None
            post_obs_0031 = 0
            while self.monotonic() < post_deadline:
                self.sleep(self.poll_interval_s)
                try:
                    ver, idle = self.read_state()
                except ReadUnavailable:
                    self.journal.record("post_recovery_read_unavailable")
                    post_obs_0031 = 0
                    continue
                last_ver = ver
                self.journal.record("post_recovery_observed", fw_ver=ver, idle=idle, life=self._last_life)
                if ver == FW_TO:
                    post_obs_0031 += 1
                    if post_obs_0031 >= 2:
                        self.journal.record("version_0031_observed", physical_acceptance=False)
                        return OUTCOME_OBSERVED_0031
                else:
                    post_obs_0031 = 0

            # 窗口结束：不做 SAFE 断言；明确标注“窗口内观测，未排除延迟执行或元数据已变”
            if last_ver == FW_FROM:
                self.journal.record("still_0055_window_elapsed_unverified", unverified=True)
                return OUTCOME_STILL_0055_IDLE
            self.journal.record("unconfirmed_after_recovery", no_retry=True)
            return OUTCOME_UNCONFIRMED_AFTER_RECOVERY
        finally:
            server.stop()

# ============================================================================
# 云客户端懒加载（只在硬锁打开且真正执行时导入，离线自检绝不触碰网络和凭据）。
# ============================================================================

def execute_real_hardware(did: str, device_ip: str, upstream_repo: Path) -> str:
    # 先过硬锁：硬锁为 False 时在此直接抛异常，绝不导入 requests 或创建任何网络会话。
    lock_guard = CandidateFlow(did=did, device_ip=device_ip, client=None, journal=None)
    lock_guard.require_unlocked()

    sys.path[:0] = [str(upstream_repo)]
    import requests  # type: ignore
    from features.official_firmware_source import XiaomiCloudClient  # type: ignore

    session = requests.Session()
    session.trust_env = False
    session.mount("https://", requests.adapters.HTTPAdapter(max_retries=0))
    try:
        client = XiaomiCloudClient(env_file=upstream_repo / "env" / "mi-cloud.env", session=session, timeout=12)
        wire = validate_transport_files()
        journal = JsonlJournal(DEFAULT_JOURNAL_DIR / "transaction-0055-to-0031.jsonl")
        flow = CandidateFlow(did=did, device_ip=device_ip, client=client, journal=journal)
        flow.bind_ip = flow.check_cloud_identity(client.devices())
        # run() 内部以 'x' 独占创建唯一固定路径事务文件；存在即拒绝，绝不删除重跑。
        return flow.run(wire)
    finally:
        session.close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--execute-once", action="store_true", help="请求真实下发（必须同时打开源码硬锁）。")
    parser.add_argument("--confirm-did", default="", help="必须与配置 DID 完全一致才允许执行。")
    parser.add_argument("--did", default=os.environ.get("AP01_CANDIDATE_DID", ""), help="仅用于离线计划回显的 DID（不联网）。")
    parser.add_argument("--device-ip", default=os.environ.get("AP01_CANDIDATE_IP", "192.168.1.x"), help="离线计划回显用 IP。")
    parser.add_argument("--upstream-repo", default=str(ROOT.parent.parent.parent / "cuktech-ap01-firmware-tools"))
    args = parser.parse_args(argv)

    wire = validate_transport_files()

    if not args.execute_once:
        plan = {
            "mode": "OFFLINE_PLAN_ONLY_NO_NETWORK",
            "hard_lock_ALLOW_HARDWARE_WRITE": ALLOW_HARDWARE_WRITE,
            "expected_current_firmware": FW_FROM,
            "expected_after_firmware": FW_TO,
            "image_bytes": len(wire),
            "wire_md5": WIRE_MD5,
            "wire_sha256": WIRE_SHA256,
            "expected_stock_0031_sha256": STOCK_0031_SHA256,
            "max_mutating_dispatches": 3,
            "mutating_order": ["ota.downgrade (RAM only)", "miIO.ota (to non-current update_slot)", "miIO.recovery {'module':'app'} (at most once, never retried)"],
            "hardware_write_performed": False,
            "host_flash_readback_available": False,
            "flash_verification_note": "HTTPS 完成不代表 Flash 写入；切槽前完整性检查完全依赖设备端 miIO.recovery 自身的 CRC32 扫描，脚本无法在主机侧证实。",
            "residual_risk": "C2: 若切槽后 0031 既不能正常启动也不能进入米家配网且 Bootloader 未自动回退，网络无法救回。",
        }
        print(json.dumps(plan, ensure_ascii=False, indent=2))
        return 0

    # --execute-once 路径：先过硬锁（硬锁为 False 时绝不进入任何网络调用）
    flow_check = CandidateFlow(did=args.confirm_did, device_ip=args.device_ip, client=None, journal=None)
    flow_check.require_unlocked()
    if args.did and args.did != args.confirm_did:
        print("STOPPED: --did 与 --confirm-did 不一致", file=sys.stderr)
        return 2
    result = execute_real_hardware(args.confirm_did, args.device_ip, Path(args.upstream_repo))
    rc = exit_code_for_outcome(result)
    print(json.dumps({"outcome": result, "exit_code": rc, "hardware_verified": False}, ensure_ascii=False, indent=2))
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
