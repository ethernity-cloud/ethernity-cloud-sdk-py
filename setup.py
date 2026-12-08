from setuptools import setup, find_packages
from pathlib import Path

this_directory = Path(__file__).parent
long_description = (this_directory / "README.md").read_text()
setup(
    name="ethernity-cloud-sdk-py",
    version="1.10.0",
    url="https://github.com/ethernity-cloud/ethernity-cloud-sdk-py",
    author="Ethernity Cloud Team",
    author_email="contact@ethernity.cloud",
    description="Ethernity Cloud SDK Python",
    long_description=long_description,
    long_description_content_type="text/markdown",
    # The test suite under tests/ is not part of the package.
    packages=find_packages(exclude=["tests", "tests.*"]),
    include_package_data=True,
    package_data={
        "ethernity_cloud_sdk_py.templates": ["src/**/*"],
    },
    install_requires=[
        "requests",
        "python-dotenv",
        "tqdm",
        "pyopenssl",
        "requests_toolbelt",
        "cryptography",
        "typing-extensions",
        # 0.5.16: run(input_data=...) and the ERROR status of a non-zero task code,
        # which ecld-run's --input and exit code rely on, and artefacts of any
        # size through the payload intake. 0.5.38: Polygon mainnet's fee
        # ceiling of 500 gwei and the variable ECLD_MAX_FEE_PER_GAS, which
        # ecld-run's sends are bounded by. 1.9.0: the runner networks
        # BLOXBERG TESTNET_POX10 and POLYGON AMOY_POX10, which
        # enums.RUNNER_NETWORKS names for the testnet PoX 1.0 members, and
        # Polygon Amoy's fee ceiling of 500 gwei. 1.9.1: a task's client
        # challenge of 32 bytes from the operating system's CSPRNG
        # (secrets.token_hex), written as 64 lowercase hex characters.
        # 1.10.0: the runner networks BLOXBERG TESTNET_POX10_UNSAFE and
        # POLYGON AMOY_POX10_UNSAFE, which enums.RUNNER_NETWORKS names for
        # the unsafe members of the testnet PoX 1.0 networks. Below 2.0.0:
        # this SDK and the runner releases 1.x are the PoX 1.0 line, the PoX
        # 2.0 line is 2.x.
        "ethernity-cloud-runner-py>=1.10.0,<2.0.0",
        "pyyaml",
        # Add other dependencies here
    ],
    entry_points={
        "console_scripts": [
            "ecld-init=ethernity_cloud_sdk_py.cli:main_init",
            "ecld-build=ethernity_cloud_sdk_py.cli:main_build",
            "ecld-publish=ethernity_cloud_sdk_py.cli:main_publish",
            "ecld-test=ethernity_cloud_sdk_py.cli:main_test",
            "ecld-info=ethernity_cloud_sdk_py.cli:main_info",
            "ecld-run=ethernity_cloud_sdk_py.cli:main_run",
        ],
    },
)
