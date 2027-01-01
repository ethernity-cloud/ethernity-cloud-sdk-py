import requests  # type: ignore
import argparse
import os, sys, time
import json
import functools
import random
from tqdm import tqdm
from requests.exceptions import RequestException, SSLError
from requests_toolbelt.multipart.encoder import (
    MultipartEncoder,
    MultipartEncoderMonitor,
)

RETRY_COUNT = 10  # Or keep configurable elsewhere

# The wait for a node's pin (wait_until_pinned): `pin/ls` asked every
# PIN_POLL_SECONDS for up to PIN_WAIT_SECONDS, each request bounded by
# PIN_READ_SECONDS; the trustedzones' pipelines wait for the bootnode alike.
PIN_POLL_SECONDS = 30
PIN_WAIT_SECONDS = 3600
PIN_READ_SECONDS = 30
# The bound of one `files/stat` (IPFSClient.stated_size).
STAT_READ_SECONDS = 30


def whole_bytes(answer, member):
    """The whole number the API's `answer` (a parsed JSON object) states in
    its `member`, a number or a text of decimal digits; None where it states
    none."""
    text = str(answer.get(member))
    return int(text) if text.isascii() and text.isdigit() else None


def wait_until_pinned(client, cid, sleep=time.sleep, now=time.monotonic):
    """Whether the node of `client` (an IPFSClient) holds `cid` under a
    recursive pin of its own (`pinned`) within PIN_WAIT_SECONDS, asked every
    PIN_POLL_SECONDS. A line naming the node and the CID is printed when
    the wait begins, and one when the pin is there."""
    print(f"\t   Waiting for {client.api_url} to pin {cid} "
          f"(every {PIN_POLL_SECONDS} s, up to {PIN_WAIT_SECONDS} s)", flush=True)
    deadline = now() + PIN_WAIT_SECONDS
    while True:
        if client.pinned(cid):
            print(f"\t✔  {cid} is pinned on {client.api_url}", flush=True)
            return True
        if now() >= deadline:
            return False
        sleep(PIN_POLL_SECONDS)

def retry_on_failure(max_attempts=RETRY_COUNT, initial_delay=10, backoff_factor=2, jitter=0.1):
    def decorator_retry(func):
        @functools.wraps(func)
        def wrapper(*args, **kwargs):
            delay = initial_delay
            for attempt in range(max_attempts):
                try:
                    # Optional: reset progress tracking if present
                    if args and hasattr(args[0], "_last_shown_mb"):
                        args[0]._last_shown_mb = -1
                        args[0].frame_index = 0

                    return func(*args, **kwargs)

                except (RequestException, SSLError, Exception) as e:
                    print(f"[Retry {attempt + 1}/{max_attempts}] {func.__name__} failed due to: {type(e).__name__} - {e}")

                    if attempt < max_attempts - 1:
                        time.sleep(delay + random.uniform(0, jitter))
                        delay *= backoff_factor  # Exponential backoff
            print("Max retry attempts reached. Operation failed.")
            return None
        return wrapper
    return decorator_retry


class IPFSClient:

    SPINNER_FRAMES = [
        '⠋', '⠙', '⠹', '⠸', '⠼',
        '⠴', '⠦', '⠧', '⠇', '⠏'
    ]

    CHECK = "\033[92m\u2714\033[0m  "
    FAIL = "\033[91m\u2718\033[0m  "

    def __init__(
        self, ipfs_endpoint, token = None
    ) -> None:
        self.api_url = ipfs_endpoint
        self.add_url = f"{self.api_url}/api/v0/add"
        self.frame_index = 0
        self.headers = {}
        self.folder_path = ""
        self.files = []
        self.total_size = 0
        self._step = "Uploading and pinning enclave to IPFS"
        # The bytes each root states, by its CID, as the API answered them
        # (stated_size): the newest answer of an add, an only-hash one among
        # them, or of `files/stat`; None where that answer states none.
        self.stated_sizes = {}

        if token:
            self.headers = {"Authorization": token}
    @retry_on_failure()
    def upload_file(self, file_path: str, only_hash: bool = False) -> None:
        """Add a file and return its CID. With only_hash the node computes
        the same CID and neither stores nor announces anything."""
        add_url = f"{self.api_url}/api/v0/add" + ("?only-hash=true" if only_hash else "")

        with open(file_path, "rb") as file:
            files = {"file": file}
            response = requests.post(add_url, files=files, headers=self.headers)

        if response.status_code == 200:
            try:
                response_data = response.json()
                ipfs_hash = response_data["Hash"]
                self.stated_sizes[ipfs_hash] = whole_bytes(response_data, "Size")
                return ipfs_hash
            except Exception as e:
                print(f"Failed to upload to IPFS. Error: {e}")
                return None
        else:
            print(f"Failed to upload to IPFS. Status code: {response.status_code}")
            print(response.text)
            return None

    def update_progress(self, monitor):
        mb_total = self.total_size / (1024 * 1024)
        mb_read = monitor.bytes_read / (1024 * 1024)

        # Convert the currently read bytes into whole MB for updating
        current_mb = int(mb_read)  # integer MB boundary

        if not hasattr(self, "_last_shown_mb"):
            self._last_shown_mb = -1

        # Update output only when a new MB has been fully read
        if current_mb > self._last_shown_mb:
            # Update the spinner frame
            self.frame_index = (self.frame_index + 1) % len(self.SPINNER_FRAMES)
            self._last_shown_mb = current_mb
            sys.stdout.write(
                f"\r\t{self.SPINNER_FRAMES[self.frame_index]}  {self._step}... {current_mb}MB/{int(mb_total)}MB"
            )
            sys.stdout.flush()

    def upload_dir(self, dir_path, attempts=3, only_hash=False):
        """Add a directory tree and return its root CID. With only_hash the
        node computes the same CID and neither stores nor announces anything.

        The enclave image is ~1.2 GB and the IPFS API answers the add only
        after the last byte, so a failure shows up after minutes of transfer:
        as a non-200 response, or as the RequestException requests raises for
        a connection dropped mid-upload (SSLError, ConnectionError). Each
        attempt re-sends the whole tree; `attempts` bounds it.
        """
        self._step = "Hashing enclave for IPFS" if only_hash else "Uploading and pinning enclave to IPFS"
        for attempt in range(1, attempts + 1):
            try:
                ipfs_hash = self._upload_dir_once(dir_path, only_hash)
            except RequestException as e:
                sys.stdout.write("\r" + f"\t{self.FAIL}{self._step}\n")
                print(f"\tthe upload connection failed: {type(e).__name__}: {e}")
                ipfs_hash = False
            if ipfs_hash:
                return ipfs_hash
            if attempt < attempts:
                print(f"\tretrying the upload ({attempt}/{attempts} failed)")
        return False

    def _upload_dir_once(self, dir_path, only_hash=False):

        self._last_shown_mb = -1
        self.frame_index = 0

        # Ensure directory path is absolute and valid for Windows
        dir_path = os.path.abspath(dir_path)

        # Gather all files in the directory as a list of file paths
        self.files = []
        for root, dirs, files in os.walk(dir_path):
            for filename in files:
                filepath = os.path.join(root, filename)
                self.files.append(filepath)

        # Compute total size of all files
        self.total_size = sum(os.path.getsize(filepath) for filepath in self.files)

        # Create the MultipartEncoder fields
        # Use relative paths as keys and values as per IPFS HTTP API expectations
        handles = [open(filepath, "rb") for filepath in self.files]
        try:
            fields = {
                os.path.relpath(filepath, dir_path).replace("\\", "/"): (
                    os.path.relpath(filepath, dir_path).replace("\\", "/"),
                    handle
                )
                for filepath, handle in zip(self.files, handles)
            }

            encoder = MultipartEncoder(fields=fields)
            monitor = MultipartEncoderMonitor(encoder, self.update_progress)

            # `timeout` is the IPFS API's own bound on the add; 60m covers a
            # 1.2 GB upload over an ordinary uplink.
            response = requests.post(
                self.add_url + "?quieter=true&stream-channels=true&wrap-with-directory=true&progress=false&timeout=60m"
                + ("&only-hash=true" if only_hash else ""),
                data=monitor,
                stream=True,
                headers={
                    **self.headers,
                    "Content-Type": monitor.content_type,
                    "Content-Length": str(self.total_size),
                    "Expect": "100-continue",
                },
            )
        finally:
            for handle in handles:
                handle.close()

        # Once done, move to the next line to avoid overwriting the last spinner line
        #sys.stdout.write("\n")

        if response.status_code == 200:
            try:
                # IPFS add endpoint often returns newline-delimited JSON. Convert it into valid JSON.
                # Example: Each line is a JSON object, so we join them with commas into an array.
                response_data = json.loads("[" + response.text.replace("\n", ",")[:-1] + "]")
                for file_info in response_data:
                    # An empty "Name" often indicates the root hash of the added directory
                    if file_info["Name"] == "":
                        ipfs_hash = file_info["Hash"]
                        self.stated_sizes[ipfs_hash] = whole_bytes(file_info, "Size")
                        sys.stdout.write("\r" + f"\t{self.CHECK}{self._step}")
                        return ipfs_hash
                # A 200 with no root entry: the API closed the add before the
                # wrapping directory was written.
                sys.stdout.write("\r" + f"\t{self.FAIL}{self._step}")
                print(f"Failed to upload to IPFS: the IPFS API returned no root hash "
                      f"({len(response.text)} bytes of response)")
                return False
            except Exception as e:
                sys.stdout.write("\r" + f"\t{self.FAIL}{self._step}")
                print(f"Failed to upload to IPFS. Error: {e}")
                return False
        else:
            sys.stdout.write("\r" + f"\t{self.FAIL}{self._step}")
            print(f"Failed to upload to IPFS. Status code: {response.status_code}")
            #print(response.text)
            return False

    def pinned(self, cid):
        """Whether `pin/ls` of this API lists `cid` among its recursive pins:
        the node holds the whole tree under a pin of its own. False also
        where the API does not answer the question."""
        try:
            response = requests.post(f"{self.api_url}/api/v0/pin/ls?arg={cid}&type=recursive",
                                     headers=self.headers, timeout=PIN_READ_SECONDS)
            keys = response.json().get("Keys") if response.status_code == 200 else None
        except (RequestException, ValueError, AttributeError):
            return False
        return isinstance(keys, dict) and cid in keys

    def stated_size(self, cid):
        """The bytes the root `cid` states, its block's length and the sizes
        its links state, as this API answers them: the `Size` of its answer
        to this client's add of it, an only-hash one's root, which the API
        does not hold, among them; for a root no add gave, the
        `CumulativeSize` of `files/stat`, asked once. None where the API
        states none."""
        if cid not in self.stated_sizes:
            try:
                response = requests.post(f"{self.api_url}/api/v0/files/stat?arg=/ipfs/{cid}",
                                         headers=self.headers, timeout=STAT_READ_SECONDS)
                stated = whole_bytes(response.json(), "CumulativeSize") if response.status_code == 200 else None
            except (RequestException, ValueError, AttributeError):
                stated = None
            self.stated_sizes[cid] = stated
        return self.stated_sizes[cid]

    def upload(self, path: str, only_hash: bool = False) -> str:
        if os.path.isfile(path):
            # It's a single file
            return self.upload_file(path, only_hash=only_hash)
        elif os.path.isdir(path):
            # It's a directory
            return self.upload_dir(path, only_hash=only_hash)
        else:
            print(f"Path {path} is neither a file nor a directory.")
            return None