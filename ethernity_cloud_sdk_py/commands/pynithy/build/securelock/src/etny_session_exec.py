"""Interactive session executor for the securelock enclave.

Runs on an order whose request's input string opens a session, with the
config the securelock read from 'session.config.securelock'. The payload's
first run sets the session's handler, and every streamed input is delivered
to it as a str of the input's bytes. On a start that keeps saved state
(etny_exec.named_state_registry) the payload is one assignment that names a
function of the backend (payload_form):

    ecld.on_input = handler          # or ___etny_on_input___ = handler

the executor sets that slot, no code of the payload runs in the first run,
and a coroutine the handler returns is run to its end on the step's worker
thread. On a start that keeps no saved state the payload is a script whose
globals are kept alive across inputs and which registers its handler:

    def ___etny_on_input___(data):
        ...
        return "reply"

A payload that sets no handler is not session-aware: each input is
answered with an explicit error output (no silent re-execution fallback),
so the dApp developer sees the problem on the first message.

Objects (every object between the trustedzone and the securelock is an
ECH2 object of the hand-over of suite 2, read under Kf with
app.forward_bytes and written under Kb with app.push_to_trustedzone and
app.seal_output; spec handover.json, the names suite2_handover.NAMES):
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
  session.control.securelock       the plaintext close or transfer and
                                   nothing else, taken once

Every input object session.input.<n> the session takes gets one output that
acks it, in the order of n: the program's; code 7 over INPUT_NOT_TEXT where
its bytes are not UTF-8; or code 33 over NOT_ANSWERED_TEXT at the close
point. A step's saves are the step's (ecld_state.begin_step): their signed
records and state objects leave in the step's output envelope (ecld_state.
step_output). A save signed while no step is in hand, in the first run or by
work the program left running between two steps, leaves at once in a save
envelope of ack -1.

The control is read at each turn of the loop and every TICK_SECONDS while a
handler runs. After `close` every input object the store holds is served in
its order, each as any input, and the session ends at the first one the
store answers absent or that does not open under Kf; before it such an
object is read again every TICK_SECONDS. `transfer` stops the step in hand,
its records dropped and the registry closed to saves, and the session ends
with no result: the process exits after the heartbeat's idle tail. The close
point is close_after_seconds after the config was read, with or without a
control: the registry is closed to every save not signed yet, the step in
hand ends under 33 with the records of the saves signed before it (its
handler is not waited for and runs on, on its worker thread), then each
input object left, from the next number on, up to the first the store
answers absent or that does not open and below max_messages, gets its 33
with no record. The session's result, once the registry is finished
(ecld_state.finish: at an end by close or by max_messages the saves in their
turn end first, at the close point the puts of the save envelopes alone are
waited for), is code 0 over its summary, the keys session (v1), reason
(CLOSED, RUNNING_PERIOD_COMPLETE or MESSAGE_CAP), seen (the input objects
taken), processed (the steps that ended under code 0), emitted (the outputs
that ack an input object) and unprocessed (the numbers answered under 33);
35 over ecld_state.FORGED_RUN_TEXT where a save envelope's record carried a
forged caller. A payload's first run that fails ends the session under its
own code, with no session.ready and no summary.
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
from suite2_handover import NAMES, ObjectRefused

HANDLER_NAME = "___etny_on_input___"
TICK_SECONDS = 2
CONTROLS = (b"close", b"transfer")
# The code and the text of an input the session ended before the program
# answered it (spec handover.json texts.notAnswered): a step's code alone,
# no result's.
NOT_ANSWERED_CODE = 33
NOT_ANSWERED_TEXT = "EXECUTION_TIMEOUT: the session ended before the program answered this input."
# _handle's outcomes where the transfer control stopped the step and where
# the close point came first; _input's answers for an object the store
# answers absent and for one that does not open under Kf.
TRANSFER = "transfer"
CUT = "cut"
ABSENT = "absent"
UNOPENED = "unopened"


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

    def _left(self):
        """The seconds to the close point, 0 once it passed."""
        return max(0.0, self.close_at - time.monotonic())

    def _initial_run(self):
        """Mark the program's start (app.mark_start), then the payload's
        first run, a run as a task's (etny_exec.execute_task_v3, its ends a
        task's) in the session's globals. Its own result is not a session
        output. On a start that keeps saved state the payload is one
        assignment of a function of the backend to a handler slot, which the
        executor sets: no code of the payload runs and no save is made, and a
        payload outside that form ends the session under PAYLOAD_NOT_DEFINED.
        On a start that keeps none the payload runs as a script: setup code
        runs, a handler may get defined, state gets created, and no step is
        in hand, so its saves leave at once in save envelopes. A clock the
        mark refuses ends the session with the app's end of it, its code and
        text, as a payload that cannot set up ends it: nothing runs and no
        session.ready is written."""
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
        of the same program would end (etny_exec.program_end); TRANSFER
        where the transfer control arrived while the handler ran, the step
        in hand dropped and the registry closed to saves; CUT where the
        close point came first, the step still in hand. The handler runs on
        a worker thread, joined in TICK_SECONDS slices, and up to the close
        point, with the control read between them; on a start that keeps
        saved state a coroutine it returns is run to its end on that thread
        (etny_exec.completing). The worker cannot be
        stopped: a cut one runs on, what it returns is dropped and a save it
        asks is refused once the registry is closed."""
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
        if etny_exec.named_state_registry():
            handler = etny_exec.completing(handler)
        box = {}

        def work():
            box["out"] = etny_exec.program_end(lambda: handler(data), step=True)

        self._busy()
        ecld_state.begin_step(seq)
        worker = threading.Thread(target=work, daemon=True)
        worker.start()
        while True:
            worker.join(min(TICK_SECONDS, self._left()))
            if not worker.is_alive():
                break
            if self._control_requested() == "transfer":
                logging.info(f"session: transfer control during input {seq}; stopping the step")
                ecld_state.discard_step()
                ecld_state.close_commits()
                return TRANSFER
            if self._left() == 0:
                logging.info(f"session: the close point came while input {seq} ran")
                return CUT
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

    def _not_answered(self, seq):
        """The output of code 33 over NOT_ANSWERED_TEXT that acks input
        `seq`."""
        self._emit(seq, NOT_ANSWERED_CODE, NOT_ANSWERED_TEXT)
        self.unprocessed.append(seq)

    def _control_requested(self):
        """The trustedzone's control, 'close' or 'transfer', or None. Its
        plaintext is the bytes close or transfer and nothing else; any other
        is no control. An object that does not open under Kf is passed over:
        the node can place one in the bucket, and only the trustedzone seals
        one under Kf. A control taken is kept."""
        if self.control is not None:
            return self.control
        if not self._present(NAMES.session_control):
            return None
        try:
            control = self.app.forward_bytes(NAMES.session_control)
        except ObjectRefused:
            return None
        if control in CONTROLS:
            self.control = control.decode("ascii")
            logging.info(f"session: {self.control} control received")
        elif control is not None:
            logging.info("session: a control that is neither close nor transfer is no control")
        return self.control

    def _input(self, seq):
        """The bytes of input object `seq`, opened under Kf; ABSENT where the
        store answers it holds none, UNOPENED where it does not open. A check
        or a read the store does not answer is made again (the app's present
        and forward_bytes)."""
        name = NAMES.session_input.format(seq)
        if not self._present(name):
            return ABSENT
        try:
            data = self.app.forward_bytes(name)
        except ObjectRefused:
            return UNOPENED
        return ABSENT if data is None else data

    def _transfer(self):
        """The transfer control: the step in hand is dropped with its
        records, the registry closed to saves, and the session ends without
        a result."""
        ecld_state.discard_step()
        ecld_state.close_commits()
        self.reason = "TRANSFERRED"
        logging.info("session: service transferred; no result")
        return TRANSFER

    def _close_point(self, seq, opened):
        """The close point: the registry closed to saves, then each input
        object from `seq` on, `opened` its bytes where they were read,
        answered under 33 with no record and no call of the handler, up to
        the first the store answers absent or that does not open, and below
        max_messages; then the session's end."""
        ecld_state.close_commits()
        self.reason = "RUNNING_PERIOD_COMPLETE"
        for n in range(seq, self.max_messages):
            data = opened if n == seq and opened is not None else self._input(n)
            if data is ABSENT or data is UNOPENED:
                break
            self.seen += 1
            self._not_answered(n)
        return self._end()

    def _end(self):
        """Code 0 over the session's summary."""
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
        if outcome is TRANSFER:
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
        # A handler-less payload is announced by the trustedzone as a code-5
        # error row. The ready object is written with a space after each
        # colon and comma (spec handover.json objects.plaintexts.ready).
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
        seq = 0
        while True:
            if self._left() == 0:
                return self._close_point(seq, None)
            control = self._control_requested()
            if control == "transfer":
                return self._transfer()
            if seq >= self.max_messages:
                self.reason = "MESSAGE_CAP"
                return self._end()
            data = self._input(seq)
            if data is ABSENT or data is UNOPENED:
                # After close the first absence ends the session, and an
                # object that does not open ends it as an absence does;
                # before it each is looked at again.
                if control == "close":
                    self.reason = "CLOSED"
                    return self._end()
                time.sleep(min(TICK_SECONDS, self._left()))
                continue
            if self._left() == 0:
                return self._close_point(seq, data)
            self.seen += 1
            text = self.app.handed_text(data)
            if text is None:
                # Bytes that are no UTF-8: an output of code 7 that acks the
                # object, with no record, and the next object.
                self._emit(seq, TaskStatus.INPUT_CHECKSUM_ERROR, self.app.INPUT_NOT_TEXT)
                seq += 1
                continue
            # The trustedzone writes the clock again before each input.
            self.app.take_clock()
            outcome = self._handle(seq, text)
            if outcome is TRANSFER:
                return self._transfer()
            if outcome is CUT:
                ecld_state.close_commits()
                self._not_answered(seq)
                self._idle()
                return self._close_point(seq + 1, None)
            code, out = outcome
            # Only successful handling counts as processed; error outputs
            # are still emitted and acked so the dApp sees them.
            if int(code) == int(TaskStatus.SUCCESS):
                self.processed += 1
            self._emit(seq, code, out)
            self._idle()
            seq += 1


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
