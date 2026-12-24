"""Interactive session executor for the securelock enclave.

Runs on an order whose request's input string opens a session, with the
config the securelock read from 'session.config.securelock'. The payload
context is created once and kept alive; every streamed input is delivered
to the handler the payload registered:

    def ___etny_on_input___(data):
        ...
        return "reply"

A payload that defines no handler is not session-aware: each input is
answered with an explicit error output (no silent re-execution fallback),
so the dApp developer sees the problem on the first message.

Objects (every object between the trustedzone and the securelock is an
ECH2 object of the hand-over of suite 2, read with
app.read_trustedzone_object under Kf and written with
app.push_to_trustedzone under Kb; spec handover.json, the names
suite2_handover.NAMES):
  session.config.securelock   {"order_id", "close_after_seconds",
                               "max_messages"}, read by the securelock
                              before the clock (suite2_handover.
                              session_config) and handed to run_session
  session.input.<seq>.securelock   one streamed input, read as its bytes,
                                   which have to be UTF-8 (else an output
                                   of code 7 over INPUT_NOT_TEXT acks it,
                                   the handler not called)
  task.clock.securelock            {"order_id", "block", "hash"} (spec
                                   handover.json clock), read by
                                   app.mark_start before the payload's
                                   first run, and the newest taken
                                   (app.take_clock) before each input is
                                   given to the handler: the floor of the
                                   state registry's reads
  run.started                      the mark: the clock's bytes, the first
                                   back object, written before the
                                   payload's first run and before
                                   session.ready
  session.ready                    {"ready": true, "handler": <bool>}
  session.output.<n>               {"ack", "code", "data", "esr": {"wallet",
                                    "commits", "objects"}} (spec
                                   session-commits.json envelope.layout),
                                   n the run's count of its outputs from 0
                                   (app.seal_output)
  session.control.securelock       'close' or 'transfer', taken once

A step's saves are the step's (ecld_state.begin_step): their signed records
and state objects leave in the step's output envelope (ecld_state.
step_output). A save signed while no step is in hand, in the first run or by
work the program left running between two steps, leaves at once in a save
envelope of ack -1. Every envelope is the run's next session.output.<n>,
sealed under the app's one lock of its back objects. The 'transfer' control
stops the step in hand, its records are dropped, the registry is closed to
saves, and the session returns no result: the process exits after the
heartbeat's idle tail. Before a result the registry is finished
(ecld_state.finish): the saves in their turn end, the registry closes and
every save envelope is taken by the store.

The TIMEOUT GUARD is the point of this module: the running period ending is
a COMPLETION, not a failure. The guard arms from the attested
close_after_seconds delta (monotonic clock -- the enclave never trusts the
node's wall clock), stops pulling inputs at the close point, gives an
in-flight handler a short grace, and finalizes through the ordinary result
path with
task code SUCCESS and a session summary, e.g.:

    {"session": "v1", "reason": "RUNNING_PERIOD_COMPLETE",
     "seen": 12, "processed": 12, "emitted": 12, "unprocessed": []}

so a full-duration session reads as 'securelock running period complete'.
The hard-kill path only remains for a guard that never returns -- a genuine
fault, refunded via the operator-fault flow.
"""

import json
import logging
import threading
import time

import ecld_state
import etny_exec
import securelock_probe
from etny_exec import TaskStatus
from log_text import error_class
from suite2_handover import NAMES

HANDLER_NAME = "___etny_on_input___"
HANDLER_GRACE_SECONDS = 30
TICK_SECONDS = 2
CONTROLS = ("close", "transfer")
# _handle's outcome when the transfer control stopped the step.
TRANSFER = "transfer"


def _resolve_handler(base_globals):
    """The session input handler, from EITHER the namespaced `ecld.on_input`
    or the legacy bare `___etny_on_input___`. `ecld.on_input` wins if both are
    set; returns None if neither is a callable (handler-less payload)."""
    ecld = base_globals.get("ecld")
    if ecld is not None:
        h = getattr(ecld, "on_input", None)
        if callable(h):
            return h
    legacy = base_globals.get(HANDLER_NAME)
    return legacy if callable(legacy) else None


class SecureLockSession:
    def __init__(self, app, config):
        """The session of `app` under `config`, its session config
        (suite2_handover.SessionConfig: the seconds to the close point,
        counted from now, and the most messages it takes)."""
        self.app = app
        self.max_messages = config.max_messages
        self.close_at = time.monotonic() + config.close_after_seconds
        self.seen = 0
        self.processed = 0
        self.emitted = 0
        self.unprocessed = []
        self.reason = "RUNNING_PERIOD_COMPLETE"
        self.globals = etny_exec.session_base_globals()
        self.probe = getattr(app, "probe", None)
        # The control once taken: its object opens once under its name.
        self.control = None

    # ------------------------------------------------------------------ pieces

    def _busy(self):
        """The beat of a payload run's start, put before the program runs
        (SecurelockProbe.busy_start)."""
        if self.probe is not None:
            self.probe.busy_start(securelock_probe.PHASE_SESSION)

    def _idle(self):
        if self.probe is not None:
            self.probe.idle()

    def _present(self, name):
        """Whether the store holds `name`, the check made again until
        answered (the app's present)."""
        return self.app.present(name)

    def _initial_run(self):
        """Mark the program's start (app.mark_start), then create the payload
        context, a run of the payload as a task's (etny_exec.execute_task_v3,
        its ends a task's) in the session's globals. Its own result is not a
        session output -- setup code runs, a handler may get defined, state
        gets created. No step is in hand: its saves leave at once in save
        envelopes. A clock the mark refuses ends the session with the app's
        end of it, its code and text, as a payload that cannot set up ends
        it: nothing runs and no session.ready is written."""
        end = self.app.mark_start()
        if end is not None:
            return end
        self._busy()
        code, result = etny_exec.execute_task_v3(
            self.app.payload_data, self.app.input_data, globals=self.globals)
        self._idle()
        logging.info(f"session: payload context created (code {code})")
        if int(code) != int(TaskStatus.SUCCESS):
            # A payload that cannot even set up cannot serve a session.
            self.reason = "PAYLOAD_SETUP_FAILED"
            return code, result
        return None

    def _handle(self, seq, data):
        """Deliver one input; returns (code, output), the step's end as a task
        of the same program would end (etny_exec.program_end), None for a
        handler that hung past its budget, or TRANSFER when the transfer
        control arrived while the handler ran. The handler runs on a worker
        thread, joined in
        TICK_SECONDS slices with the control read between them, so a hung
        payload cannot outlive the timeout guard and a transfer stops the
        step. The worker itself cannot be interrupted: it is abandoned, the
        beats stay busy 1 until the probe's stop() writes the idle tail
        (busy 0, phase E on every exit path), and the trustedzone decides
        41 or 42 from the outputs it holds."""
        handler = _resolve_handler(self.globals)
        if not callable(handler):
            # No silent fallback: a payload without a handler is not
            # session-aware, so every input gets an explicit, acked error.
            return (int(TaskStatus.PAYLOAD_NOT_DEFINED),
                    "SESSION_HANDLER_NOT_DEFINED: this payload defines no "
                    "session input handler, so streamed inputs cannot be "
                    "processed. Set ecld.on_input = def handler(data): ... "
                    "(or the legacy ___etny_on_input___) in the payload and "
                    "republish.")
        box = {}

        def work():
            box["out"] = etny_exec.program_end(lambda: handler(data), step=True)

        self._busy()
        ecld_state.begin_step(seq)
        worker = threading.Thread(target=work, daemon=True)
        worker.start()
        deadline = time.monotonic() + max(HANDLER_GRACE_SECONDS, self.close_at - time.monotonic())
        while True:
            worker.join(min(TICK_SECONDS, max(0.0, deadline - time.monotonic())))
            if not worker.is_alive():
                break
            if self._control_requested() == "transfer":
                logging.info(f"session: transfer control during input {seq}; stopping the step")
                return TRANSFER
            if time.monotonic() >= deadline:
                logging.error(f"session: handler hung on input {seq}; abandoning")
                self.unprocessed.append(seq)
                ecld_state.discard_step()
                return None
        return box.get("out", (int(TaskStatus.SYSTEM_ERROR), "SESSION HANDLER LOST"))

    def _emit(self, ack_seq, code, data):
        """The output that acks input `ack_seq`: its envelope {ack, code,
        data, esr: {wallet, commits, objects}} with the records and the state
        objects of the step in hand, none where no step is in hand
        (ecld_state.step_output: a record whose callerUsed the payload forged
        makes it a SECURITY_VIOLATION, a step above the bound one of code 61),
        sealed as the run's next session.output.<n> (app.seal_output) and put
        until the store takes it."""
        ecld_state.step_output(ack_seq, int(code), data, self.app.seal_output)()
        self.emitted += 1

    def _control_requested(self):
        """The trustedzone's control, 'close' or 'transfer', or None. An
        object that does not open is ignored: the node can place one in the
        bucket, and only the trustedzone seals one under Kf. A control taken
        is kept."""
        if self.control is not None:
            return self.control
        if not self._present(NAMES.session_control):
            return None
        try:
            control = self.app.read_trustedzone_object(NAMES.session_control).strip()
        except Exception:
            return None
        if control in CONTROLS:
            self.control = control
        return self.control

    def _transfer(self):
        """The transfer control: the step in hand is dropped with its
        records, the registry closed to saves, and the session ends without
        a result."""
        ecld_state.discard_step()
        ecld_state.close_commits()
        self.reason = "TRANSFERRED"
        logging.info("session: service transferred; no result")
        return None

    # --------------------------------------------------------------------- run

    def run(self):
        """The session's result, None when the service was transferred. On
        every exit with a result the registry is finished first
        (ecld_state.finish): the saves in their turn end, the registry
        closes and every save envelope is taken by the store; a save
        envelope's record that carried a forged caller makes the result a
        SECURITY_VIOLATION. A failure of the executor itself is the task's
        SYSTEM_ERROR, never a hang."""
        try:
            outcome = self._serve()
        except Exception as e:
            # Logged by class: the error can quote the payload's data, as
            # int() quotes a code that is not an integer.
            logging.error(f"session executor failed: {error_class(e)}")
            outcome = (TaskStatus.SYSTEM_ERROR, f"SESSION EXECUTOR ERROR: {e}")
        if outcome is None:
            return None
        if ecld_state.finish():
            return TaskStatus.SECURITY_VIOLATION, ecld_state.FORGED_RUN_TEXT
        return outcome

    def _serve(self):
        setup_failure = self._initial_run()
        if setup_failure is not None:
            return setup_failure
        # READINESS HANDSHAKE: tell the trustedzone this securelock speaks the
        # session protocol AND whether the payload defined an input handler.
        # A pre-session securelock never writes this (the trustedzone answers
        # every input with an explicit error), and a handler-less payload is
        # announced by the trustedzone as a signed code-5 error row on the
        # DP-request metadata side before any input is even sent.
        try:
            ready = json.dumps({
                "ready": True,
                "handler": callable(_resolve_handler(self.globals)),
            })
            self.app.push_to_trustedzone(ready, NAMES.session_ready)
        except Exception as e:
            # Logged by class: the handler is read from the payload's globals,
            # whose objects can raise with the payload's data.
            logging.error(f"session: could not publish readiness: {error_class(e)}")
        next_seq = 0
        while True:
            now = time.monotonic()
            if now >= self.close_at:
                self.reason = "RUNNING_PERIOD_COMPLETE"
                break
            control = self._control_requested()
            if control == "transfer":
                return self._transfer()
            if control == "close":
                self.reason = "CLOSED"
                break
            if next_seq >= self.max_messages:
                self.reason = "MESSAGE_CAP"
                break
            obj = NAMES.session_input.format(next_seq)
            if not self._present(obj):
                time.sleep(TICK_SECONDS)
                continue
            try:
                data = self.app.read_trustedzone_bytes(obj)
            except Exception as e:
                logging.error(f"session: input {next_seq} failed verification: {error_class(e)}")
                time.sleep(TICK_SECONDS)
                continue
            self.seen += 1
            text = self.app.handed_text(data)
            if text is None:
                # Bytes that are no UTF-8: an output of code 7 that acks the
                # object, with no record, and the next object.
                self._emit(next_seq, TaskStatus.INPUT_CHECKSUM_ERROR, self.app.INPUT_NOT_TEXT)
                next_seq += 1
                continue
            # The trustedzone writes the clock again before each input.
            self.app.take_clock()
            outcome = self._handle(next_seq, text)
            if outcome is TRANSFER:
                return self._transfer()
            if outcome is not None:
                code, out = outcome
                # Only successful handling counts as processed; error outputs
                # (handler missing / handler raised) are still emitted+acked
                # so the dApp sees them, but the summary stays truthful.
                if int(code) == int(TaskStatus.SUCCESS):
                    self.processed += 1
                self._emit(next_seq, code, out)
                self._idle()
            next_seq += 1
        summary = {
            "session": "v1",
            "reason": self.reason,
            "seen": self.seen,
            "processed": self.processed,
            "emitted": self.emitted,
            "unprocessed": self.unprocessed,
        }
        # The summary is the session's result and is not logged.
        logging.info("session: finalizing")
        return (TaskStatus.SUCCESS, json.dumps(summary))


def run_session(app, config):
    """Entry point used by securelock.execute(), `config` the session's
    config the securelock read. None when the service was transferred (no
    result is written); a failure of the executor is an ordinary task error,
    never a hang."""
    try:
        return SecureLockSession(app, config).run()
    except Exception as e:
        # Logged by class: the error can quote the payload's data.
        logging.error(f"session executor failed: {error_class(e)}")
        return (TaskStatus.SYSTEM_ERROR, f"SESSION EXECUTOR ERROR: {e}")
