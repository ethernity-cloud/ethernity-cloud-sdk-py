"""ecld-test's emulated enclave challenge (local_api._challenge), the
enclave_challenge of its task answer and the last field of its
result_string: 20 base36 characters, each drawn with secrets.choice from the
operating system's CSPRNG and none with the random module."""
import random
import string

from tests.f_session_support import load_modules


def test_the_challenge_is_drawn_from_the_csprng(monkeypatch):
    local_api = load_modules(monkeypatch)["local_api"]
    drawn = []

    def choice(alphabet):
        drawn.append(alphabet)
        return "q"

    def refused(sequence):
        raise AssertionError("random.choice drew the challenge")
    monkeypatch.setattr(local_api.secrets, "choice", choice)
    monkeypatch.setattr(random, "choice", refused)
    assert local_api._challenge() == "q" * 20
    assert drawn == [string.ascii_lowercase + string.digits] * 20
    response = local_api.run_task('___etny_result___("ok")', None)
    assert response["enclave_challenge"] == "q" * 20
    assert response["result_string"] == "v3:%s:%s:%s:" % (response["task_code"], response["checksum"], "q" * 20)
