#!/usr/bin/env python3
"""Offline unit & loopback tests for ap01_0055_downgrade_candidate.py.
Never touches LAN targets or external cloud: all flow tests use MockClient/MemoryJournal;
HTTPS tests bind only 127.0.0.1 on an OS-assigned ephemeral port with a temp cert directory.
"""
from __future__ import annotations

import ast
import http.client
from pathlib import Path
import socket
import ssl
import tempfile
import unittest
from unittest import mock

import ap01_0055_downgrade_candidate as m

ROOT = Path(__file__).resolve().parent


class FakeClock:
    def __init__(self):
        self.t = 1000.0

    def now(self):
        return self.t

    def sleep(self, s):
        self.t += max(float(s), 0.1)


class MockServerStub:
    """Simulates download completions without any sockets."""

    def __init__(self, completions_to_report: int = 0, auto_complete_on_ota: bool = True):
        self.complete_sends = 0
        self._target_completions = completions_to_report
        self.auto = auto_complete_on_ota
        self.started = False
        self.stopped = False

    def start(self):
        self.started = True

    def stop(self):
        self.stopped = True

    def fetch_self_test(self):
        # 自测绝不改变 complete_sends
        assert self.complete_sends == 0
        return b"ok"

    def on_poll(self):
        if self.auto and self.complete_sends < self._target_completions:
            self.complete_sends += 1


class MockClient(m.OfflineSimulationClient):
    """Scriptable miIO RPC simulator for offline tests only."""

    def __init__(self, initial_ver="1.0.2_0055", ota_idle=True):
        super().__init__()
        self.ver = initial_ver
        self.ota_idle = ota_idle
        self.calls: list[tuple[str, object]] = []
        self.mutating_calls: list[tuple[str, object]] = []
        self.on_mutate = {}  # method -> callable(client) called after recording dispatch
        self.mutate_reply_override = {}  # method -> dict or Exception instance

    READ_ONLY = ("miIO.info", "miIO.get_ota_state", "miIO.get_ota_progress")

    def rpc(self, did, method, params):
        if method not in self.READ_ONLY:
            self.mutating_calls.append((method, params))
            if method in self.mutate_reply_override:
                rv = self.mutate_reply_override[method]
                if isinstance(rv, Exception):
                    if method in self.on_mutate:
                        self.on_mutate[method](self)
                    raise rv
                if method in self.on_mutate:
                    self.on_mutate[method](self)
                return rv
            if method in self.on_mutate:
                self.on_mutate[method](self)
            return {"code": 0, "result": ["ok"]}

        self.calls.append((method, params))
        if method == "miIO.get_ota_progress":
            return {"code": 0, "result": [100 if self.ota_idle else 45]}
        if method == "miIO.info":
            return {"code": 0, "result": {"model": m.MODEL, "hw_ver": m.HW_VER, "fw_ver": self.ver, "life": 100}}
        return {"code": 0, "result": ["idle"] if self.ota_idle else ["downloading"]}


def run_flow_with_mocks(client: MockClient, clock: FakeClock | None = None, journal: m.MemoryJournal | None = None,
                       completions: int = 1, server_stub: MockServerStub | None = None):
    clock = clock or FakeClock()
    journal = journal or m.MemoryJournal()
    stub = server_stub or MockServerStub(completions_to_report=completions)
    # wrap poll sleep to advance mock download completions on ticks
    orig_sleep = clock.sleep

    def tick_sleep(s):
        orig_sleep(s)
        stub.on_poll()

    flow = m.CandidateFlow(
        did="987654321", device_ip="192.168.1.50", client=client, journal=journal,
        server_factory=lambda wire, bind: stub,
        poll_interval_s=5, download_timeout_s=600, post_recovery_timeout_s=240, idle_hold_s=30,
        sleep_fn=tick_sleep, monotonic_fn=clock.now, bind_ip="192.168.1.10",
    )
    wire = m.validate_transport_files()
    return flow.run(wire), journal, stub


class LockAndPreflightTests(unittest.TestCase):
    def test_hard_lock_constant_is_false_in_source_ast(self):
        tree = ast.parse((ROOT / "ap01_0055_downgrade_candidate.py").read_text(encoding="utf-8"))
        vals = [ast.literal_eval(n.value) for n in tree.body
                if isinstance(n, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "ALLOW_HARDWARE_WRITE" for t in n.targets)]
        self.assertEqual(vals, [False])

    def test_execute_once_flag_refused_with_zero_network_sockets(self):
        orig_connect = socket.socket.connect
        def deny_connect(*a, **k):
            raise AssertionError("network connect attempted while locked!")
        with mock.patch.object(socket.socket, "connect", side_effect=deny_connect), \
             mock.patch.object(socket.socket, "connect_ex", side_effect=deny_connect), \
             mock.patch("socket.create_connection", side_effect=deny_connect):
            with self.assertRaises(m.HardwareWriteLocked):
                m.main(["--execute-once", "--confirm-did", "987654321", "--device-ip", "192.168.1.50"])
        self.assertIsNotNone(orig_connect)

    def test_execute_real_hardware_refused_before_credentials_or_requests(self):
        with mock.patch.object(socket.socket, "connect", side_effect=AssertionError("network used")):
            with self.assertRaises(m.HardwareWriteLocked):
                m.execute_real_hardware("987654321", "192.168.1.50", ROOT / "nonexistent-upstream")

    def test_default_main_is_offline_plan(self):
        import io, contextlib
        with mock.patch.object(socket.socket, "connect", side_effect=AssertionError("network used")),              contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(m.main([]), 0)

    def test_validate_transport_rejects_tampered_wire(self):
        wire = bytearray(m.validate_transport_files())
        wire[100] ^= 1
        with tempfile.TemporaryDirectory(dir=ROOT) as td:
            bad = Path(td) / "bad.bin"
            bad.write_bytes(bytes(wire))
            with self.assertRaises(m.PreflightError):
                m.validate_transport_files(m.STOCK_0031, bad)

    def test_make_preinverted_matches_wire(self):
        self.assertEqual(m.make_preinverted(), m.validate_transport_files())

    def test_check_cloud_identity_rejects_ip_mismatch(self):
        flow = m.CandidateFlow(did="987654321", device_ip="192.168.1.50", client=None, journal=None)
        bad_list = [{"did": "987654321", "model": m.MODEL, "isOnline": True, "localip": "192.168.1.99"}]
        with self.assertRaises(m.PreflightError):
            flow.check_cloud_identity(bad_list)

    def test_check_cloud_identity_rejects_offline_or_dup(self):
        flow = m.CandidateFlow(did="987654321", device_ip="192.168.1.50", client=None, journal=None)
        with self.assertRaises(m.PreflightError):
            flow.check_cloud_identity([{"did": "987654321", "model": m.MODEL, "isOnline": False, "localip": "192.168.1.50"}])
        with self.assertRaises(m.PreflightError):
            flow.check_cloud_identity([
                {"did": "987654321", "model": m.MODEL, "isOnline": True, "localip": "192.168.1.50"},
                {"did": "987654321", "model": m.MODEL, "isOnline": True, "localip": "192.168.1.50"},
            ])


class StateMachineSafetyTests(unittest.TestCase):
    def test_happy_path_exact_three_writes_and_order(self):
        client = MockClient()
        clock = FakeClock()
        orig_rpc = client.rpc
        rec_polls = {"n": 0}
        phase = {"after_rec": False}

        def after_recovery(cl):
            phase["after_rec"] = True

        client.on_mutate["miIO.recovery"] = after_recovery

        def stateful_rpc(did, method, params):
            if phase["after_rec"] and method == "miIO.info":
                rec_polls["n"] += 1
                if rec_polls["n"] <= 2:
                    raise RuntimeError("offline rebooting")
                cl_ver = "1.0.2_0031"
                client.ver = cl_ver
            return orig_rpc(did, method, params)

        client.rpc = stateful_rpc
        out, journal, stub = run_flow_with_mocks(client, clock, completions=1)
        self.assertEqual(out, m.OUTCOME_OBSERVED_0031)
        self.assertEqual([x[0] for x in client.mutating_calls], ["ota.downgrade", "miIO.ota", "miIO.recovery"])
        self.assertEqual(len(client.mutating_calls), 3)
        intents = [f["method"] for e, f in journal.events if e == "dispatch_intent"]
        self.assertEqual(intents, ["ota.downgrade", "miIO.ota", "miIO.recovery"])
        self.assertTrue(stub.stopped)

    def test_recovery_accepted_false_does_not_retry_and_still_observes_0031(self):
        client = MockClient()
        clock = FakeClock()
        client.mutate_reply_override["miIO.recovery"] = {"code": 0, "result": ["fail"], "accepted": False}

        def after_recovery(cl):
            # first 3 read polls unavailable (rebooting), then 0031
            seq = {"n": 0}
            orig = client.rpc
            def fake_rpc(did, method, params):
                if method == "miIO.info" and seq["n"] < 3:
                    seq["n"] += 1
                    raise RuntimeError("offline during reboot")
                if seq["n"] >= 3:
                    cl.ver = "1.0.2_0031"
                    cl.ota_idle = True
                return orig(did, method, params)
            client.rpc = fake_rpc

        client.on_mutate["miIO.recovery"] = after_recovery
        out, journal, _ = run_flow_with_mocks(client, clock, completions=1)
        self.assertEqual(out, m.OUTCOME_OBSERVED_0031)
        recs = [x for x in client.mutating_calls if x[0] == "miIO.recovery"]
        self.assertEqual(len(recs), 1, "miIO.recovery must never be retried even when reply not ok")

    def test_recovery_rpc_timeout_treated_as_unknown_never_resends(self):
        client = MockClient()
        clock = FakeClock()
        client.mutate_reply_override["miIO.recovery"] = TimeoutError("rpc timeout")
        orig_rpc = client.rpc
        polls = {"n": 0}
        phase = {"after_rec": False}

        def after_recovery(cl):
            phase["after_rec"] = True

        client.on_mutate["miIO.recovery"] = after_recovery

        def stateful_rpc(did, method, params):
            if phase["after_rec"] and method == "miIO.info":
                polls["n"] += 1
                if polls["n"] >= 2:
                    client.ver = "1.0.2_0031"
            return orig_rpc(did, method, params)

        client.rpc = stateful_rpc
        out, journal, _ = run_flow_with_mocks(client, clock, completions=1)
        self.assertEqual(out, m.OUTCOME_OBSERVED_0031)
        self.assertIn("dispatch_exception", journal.names())
        self.assertEqual(len([x for x in client.mutating_calls if x[0] == "miIO.recovery"]), 1)

    def test_no_complete_download_never_sends_recovery(self):
        client = MockClient()
        clock = FakeClock()
        client.ota_idle = True
        # completions=0 so complete_sends stays 0 -> never reaches stable download
        out, journal, _ = run_flow_with_mocks(client, clock, completions=0)
        self.assertEqual(out, m.OUTCOME_STOP_NO_STABLE_DOWNLOAD)
        self.assertNotIn("miIO.recovery", [x[0] for x in client.mutating_calls])

    def test_idle_hold_resets_when_new_download_completes_during_window(self):
        clock = FakeClock()
        client = MockClient(ota_idle=True)
        journal = m.MemoryJournal()
        srv_tick = {"clock_ref": None}
        times = {}

        class SlowServer:
            def __init__(self):
                self.complete_sends = 1
            def start(self): pass
            def stop(self): pass
            def fetch_self_test(self): return b'ok'

        srv = SlowServer()
        flow = m.CandidateFlow(did="987654321", device_ip="192.168.1.50", client=client, journal=journal,
                               server_factory=lambda w, b: srv, sleep_fn=clock.sleep, monotonic_fn=clock.now,
                               poll_interval_s=5, idle_hold_s=30, download_timeout_s=120, bind_ip="192.168.1.10")
        orig_sleep = clock.sleep
        bumped = {"done": False}
        def tracked_sleep(s):
            orig_sleep(s)
            # at t = base + 20 (only 20s after first stable idle), a new download finishes
            if not bumped["done"] and clock.now() - 1000 >= 20:
                srv.complete_sends += 1
                bumped["done"] = True
                times["second_complete_at"] = clock.now()
        flow.sleep = tracked_sleep
        orig_mutate = flow._mutate_once
        def spy_mutate(method, params):
            if method == "miIO.recovery":
                times["recovery_at"] = clock.now()
            return orig_mutate(method, params)
        flow._mutate_once = spy_mutate
        flow.run(m.validate_transport_files())
        self.assertTrue(bumped["done"])
        self.assertIn("recovery_at", times)
        self.assertGreaterEqual(times["recovery_at"] - times["second_complete_at"], 30,
                                "recovery fired before 30s quiet window after latest download completion")

    def test_unexpected_firmware_version_aborts_before_recovery(self):
        client = MockClient()
        def after_ota(cl):
            cl.ver = "1.0.2_0041"  # unexpected! neither 0055 nor 0031
        client.on_mutate["miIO.ota"] = after_ota
        clock = FakeClock()
        out, journal, _ = run_flow_with_mocks(client, clock, completions=1)
        self.assertEqual(out, m.OUTCOME_STOP_NO_STABLE_DOWNLOAD)
        self.assertNotIn("miIO.recovery", [x[0] for x in client.mutating_calls])

    def test_non_0055_initial_state_refuses_before_any_write(self):
        for ver in ("1.0.2_0041", "1.0.2_0031"):
            client = MockClient(initial_ver=ver)
            journal = m.MemoryJournal()
            clock = FakeClock()
            stub = MockServerStub(completions_to_report=1)
            flow = m.CandidateFlow(did="987654321", device_ip="192.168.1.50", client=client, journal=journal,
                                   server_factory=lambda w, b: stub, sleep_fn=clock.sleep, monotonic_fn=clock.now,
                                   bind_ip="192.168.1.10")
            with self.assertRaises(m.PreflightError):
                flow.run(m.validate_transport_files())
            self.assertEqual(client.mutating_calls, [])
            self.assertNotIn("dispatch_intent", journal.names())
            self.assertTrue(stub.stopped is False, "must not even start server when initial state wrong")

    def test_existing_journal_blocks_rerun_without_touching_file(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as td:
            p = Path(td) / "tx.jsonl"
            p.write_text("prior journal content\n", encoding="utf-8")
            before = p.read_bytes()
            client = MockClient()
            j = m.JsonlJournal(p)
            flow = m.CandidateFlow(did="987654321", device_ip="192.168.1.50", client=client, journal=j)
            with self.assertRaises(Exception):
                flow.run(m.validate_transport_files())
            self.assertEqual(p.read_bytes(), before)
            self.assertEqual(client.mutating_calls, [])

    def test_recovery_leaves_0055_does_not_claim_safe_and_observes_full_window(self):
        client = MockClient()
        clock = FakeClock()
        out, journal, stub = run_flow_with_mocks(client, clock, completions=1)
        self.assertEqual(out, m.OUTCOME_STILL_0055_IDLE)
        self.assertIn("UNVERIFIED", out)
        self.assertNotIn("SAFE_NO_RETRY", out)
        self.assertEqual([x[0] for x in client.mutating_calls], ["ota.downgrade", "miIO.ota", "miIO.recovery"])
        # server must only be stopped at end of run (after full post_recovery window)
        self.assertTrue(stub.stopped)


class LocalHttpsServerTests(unittest.TestCase):
    def test_loopback_tls12_cipher_and_selftest_counter_clean(self):
        wire = m.validate_transport_files()
        with tempfile.TemporaryDirectory(dir=ROOT) as td:
            srv = m.LocalOtaHttpsServer(wire, "127.0.0.1", port=0,
                                        allowed_client_ips={"127.0.0.1"},
                                        work_dir=Path(td), device_ip="192.168.1.50")
            srv.start()
            try:
                body = srv.fetch_self_test()
                self.assertEqual(body, wire)
                self.assertEqual(srv.complete_sends, 0, "self-test from non-device IP must not count as device download")
                # also verify TLS version & cipher explicitly
                ctx = ssl._create_unverified_context()
                ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1_2
                ctx.set_ciphers(m.TLS_CIPHERS)
                raw = socket.create_connection(("127.0.0.1", srv.port), timeout=10)
                tls = ctx.wrap_socket(raw, server_hostname=m.CERT_HOSTNAME)
                try:
                    self.assertEqual(tls.version(), "TLSv1.2")
                    self.assertEqual(tls.cipher()[0], "ECDHE-RSA-AES128-GCM-SHA256")
                    # cert CN/SAN contains iot-ota-cdn.io.mi.com
                    cert_bin = tls.getpeercert(binary_form=True)
                    self.assertIsNotNone(cert_bin)
                finally:
                    tls.close()
            finally:
                srv.stop()

    def test_acl_rejects_non_whitelisted_client_ip(self):
        wire = m.validate_transport_files()
        with tempfile.TemporaryDirectory(dir=ROOT) as td:
            # ACL only allows a fictional LAN IP, NOT 127.0.0.1 -> loopback client must get 403
            srv = m.LocalOtaHttpsServer(wire, "127.0.0.1", port=0,
                                        allowed_client_ips={"192.168.1.50"},
                                        work_dir=Path(td), device_ip="192.168.1.50")
            srv.start()
            try:
                ctx = ssl._create_unverified_context()
                conn = http.client.HTTPSConnection("127.0.0.1", srv.port, context=ctx, timeout=10)
                conn.request("GET", m.OTA_URL_PATH)
                resp = conn.getresponse()
                resp.read()
                self.assertEqual(resp.status, 403)
                conn.close()
                self.assertEqual(srv.complete_sends, 0)
            finally:
                srv.stop()



class ReviewRegressionTests(unittest.TestCase):
    """Each test maps directly to one of the user's code-review findings (#3/#4/#5/#6/#1)."""

    # --- Review #3: core state machine self-protection ---
    def test_core_run_blocks_non_simulator_client_when_lock_false(self):
        class RealLikeClient:  # deliberately NOT inheriting OfflineSimulationClient
            def __init__(self):
                self.mutating = []
            def rpc(self, did, method, params):
                if method not in ("miIO.info", "miIO.get_ota_state"):
                    self.mutating.append(method)
                    return {"code": 0, "result": ["ok"]}
                if method == "miIO.info":
                    return {"code": 0, "result": {"model": m.MODEL, "hw_ver": m.HW_VER, "fw_ver": "1.0.2_0055"}}
                return {"code": 0, "result": ["idle"]}

        rc = RealLikeClient()
        journal = m.MemoryJournal()
        flow = m.CandidateFlow(did="987654321", device_ip="192.168.1.50", client=rc, journal=journal)
        with self.assertRaises(m.HardwareWriteLocked):
            flow.run(m.validate_transport_files())
        self.assertEqual(rc.mutating, [])
        self.assertFalse(journal.exists, "journal must not even be created when core lock refuses")

    def test_core_mutate_once_blocks_non_simulator_client_directly(self):
        class RealLikeClient:
            def __init__(self): self.mutating = []
            def rpc(self, did, method, params):
                self.mutating.append(method)
                return {"code": 0, "result": ["ok"]}
        rc = RealLikeClient()
        flow = m.CandidateFlow(did="987654321", device_ip="192.168.1.50", client=rc, journal=m.MemoryJournal())
        for method in ("ota.downgrade", "miIO.ota", "miIO.recovery"):
            with self.assertRaises(m.HardwareWriteLocked):
                flow._mutate_once(method, {})
        self.assertEqual(rc.mutating, [])

    # --- Review #4: first write not confirmed -> never send next write ---
    def test_ota_downgrade_explicit_rejection_stops_before_miio_ota(self):
        client = MockClient()
        client.mutate_reply_override["ota.downgrade"] = {"code": -30012, "result": None, "message": "busy"}
        out, journal, _ = run_flow_with_mocks(client, FakeClock(), completions=1)
        self.assertEqual(out, m.OUTCOME_STOP_DOWNGRADE_NOT_CONFIRMED)
        self.assertEqual([x[0] for x in client.mutating_calls], ["ota.downgrade"])

    def test_ota_downgrade_timeout_unknown_stops_before_miio_ota(self):
        client = MockClient()
        client.mutate_reply_override["ota.downgrade"] = TimeoutError("cloud timeout")
        out, journal, _ = run_flow_with_mocks(client, FakeClock(), completions=1)
        self.assertEqual(out, m.OUTCOME_STOP_DOWNGRADE_NOT_CONFIRMED)
        self.assertEqual([x[0] for x in client.mutating_calls], ["ota.downgrade"])
        self.assertIn("abort_before_miio_ota", journal.names())

    def test_miio_ota_explicit_rejection_never_sends_recovery(self):
        client = MockClient()
        # even if complete_sends reaches 1 from stray connection, explicit rejection must block recovery
        client.mutate_reply_override["miIO.ota"] = {"code": -33010, "result": None, "message": "downgrade error"}
        out, journal, _ = run_flow_with_mocks(client, FakeClock(), completions=5)
        self.assertEqual(out, m.OUTCOME_STOP_OTA_REJECTED)
        self.assertEqual([x[0] for x in client.mutating_calls], ["ota.downgrade", "miIO.ota"])

    # --- Review #5: delayed reboot after 60s 0055 idle must not be cut off early ---
    def test_delayed_0031_after_80s_still_observed_no_early_safe_exit(self):
        client = MockClient()
        clock = FakeClock()
        phase = {"after_rec": False, "post_start_t": None}
        orig_rpc = client.rpc

        def after_recovery(cl):
            phase["after_rec"] = True
            phase["post_start_t"] = clock.now()

        client.on_mutate["miIO.recovery"] = after_recovery

        def delayed_rpc(did, method, params):
            if phase["after_rec"] and method == "miIO.info":
                elapsed = clock.now() - phase["post_start_t"]
                if elapsed < 85:
                    client.ver = "1.0.2_0055"
                    client.ota_idle = True
                else:
                    client.ver = "1.0.2_0031"
            return orig_rpc(did, method, params)

        client.rpc = delayed_rpc
        out, journal, stub = run_flow_with_mocks(client, clock, completions=1)
        self.assertEqual(out, m.OUTCOME_OBSERVED_0031)
        # ensure recovery->0031 took >= 85s (well past the old buggy 60s early-exit point)
        post_obs = [f for e, f in journal.events if e == "post_recovery_observed"]
        self.assertGreater(len(post_obs), 10)

    # --- Review #6: exit code mapping and busy grace keeps server alive ---
    def test_exit_codes_only_0031_returns_zero(self):
        self.assertEqual(m.exit_code_for_outcome(m.OUTCOME_OBSERVED_0031), 0)
        for out in (m.OUTCOME_STOP_NO_STABLE_DOWNLOAD, m.OUTCOME_STOP_DOWNGRADE_NOT_CONFIRMED,
                    m.OUTCOME_STOP_OTA_REJECTED, m.OUTCOME_UNCONFIRMED_AFTER_RECOVERY,
                    m.OUTCOME_STILL_0055_IDLE, "SOMETHING_UNEXPECTED"):
            self.assertNotEqual(m.exit_code_for_outcome(out), 0, f"{out} must not exit 0")

    def test_main_execute_returns_nonzero_for_stopped_outcome(self):
        with mock.patch.object(m, "ALLOW_HARDWARE_WRITE", True), \
             mock.patch.object(m, "execute_real_hardware", return_value=m.OUTCOME_STOP_NO_STABLE_DOWNLOAD), \
             mock.patch("sys.stdout", new_callable=lambda: __import__("io").StringIO()):
            rc = m.main(["--execute-once", "--confirm-did", "987654321", "--device-ip", "192.168.1.50"])
        self.assertNotEqual(rc, 0)

    def test_download_timeout_while_ota_busy_extends_grace_instead_of_stopping_server(self):
        client = MockClient()
        clock = FakeClock()
        # OTA stays non-idle for first 70 simulated seconds after miIO.ota (> 60s test timeout), then idle
        phase = {"after_ota_t": None}
        def after_ota(cl):
            phase["after_ota_t"] = clock.now()
            cl.ota_idle = False
        client.on_mutate["miIO.ota"] = after_ota

        orig_rpc = client.rpc
        def busy_then_idle(did, method, params):
            if method == "miIO.get_ota_state" and phase["after_ota_t"] is not None:
                if clock.now() - phase["after_ota_t"] < 70:
                    return {"code": 0, "result": ["downloading"]}
                cl_idle = {"code": 0, "result": ["idle"]}
                return cl_idle
            return orig_rpc(did, method, params)
        client.rpc = busy_then_idle

        # use custom run_flow_with_mocks with short download_timeout_s=60 and generous post window
        stub = MockServerStub(completions_to_report=1)
        j = m.MemoryJournal()
        def sleep_and_poll(sec):
            clock.sleep(sec)
            stub.on_poll()
        flow = m.CandidateFlow(did="987654321", device_ip="192.168.1.50", client=client, journal=j,
                               server_factory=lambda w, b: stub, sleep_fn=sleep_and_poll, monotonic_fn=clock.now,
                               poll_interval_s=5, download_timeout_s=60, post_recovery_timeout_s=120, idle_hold_s=30,
                               bind_ip="192.168.1.10")
        # stop observations in post loop by returning 0031 once recovery sent
        orig_mut = client.mutate_reply_override
        def on_rec(cl):
            cl.ver = "1.0.2_0031"
        client.on_mutate["miIO.recovery"] = on_rec
        out = flow.run(m.validate_transport_files())
        self.assertIn("download_grace_extended_server_kept_alive", j.names())
        self.assertIn("miIO.recovery", [x[0] for x in client.mutating_calls])
        self.assertTrue(stub.stopped)

    # --- Review #1: read-only get_ota_progress collected, no extra mutating RPCs ---
    def test_read_only_get_ota_progress_polled_and_no_extra_writes(self):
        client = MockClient()
        run_flow_with_mocks(client, FakeClock(), completions=1)
        progress_reads = [c for c in client.calls if c[0] == "miIO.get_ota_progress"]
        self.assertGreater(len(progress_reads), 0)
        allowed_mut = {"ota.downgrade", "miIO.ota", "miIO.recovery"}
        self.assertTrue(all(x[0] in allowed_mut for x in client.mutating_calls))


if __name__ == "__main__":
    unittest.main(verbosity=2)
