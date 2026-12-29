from pathlib import Path
from ethernity_cloud_sdk_py.commands import pox_check
from ethernity_cloud_sdk_py.commands.config import Config
from ethernity_cloud_sdk_py.commands.pynithy.build import BUILD_RECORD

config = Config(Path(".config.json").resolve())
config.load()


def main():
    # The network is checked before anything else (pox_check): a refused
    # network ends the build with the project as it stands.
    pox_check.require(config.read("BLOCKCHAIN_NETWORK"), config.read_esr().get("enabled"))
    version = config.read("VERSION")
    project_name = config.read("PROJECT_NAME")
    version += 1

    config.write("VERSION", version)
    config.write("IPFS_HASH", "")
    # A build that ends part-way leaves no record a publish could take for
    # its own (pynithy/build.py BUILD_RECORD).
    for key in BUILD_RECORD:
        config.write(key, "")
    dapp_type = config.read("DAPP_TYPE")
    print(f"""\u276f\u276f Initializing build process
   Project name: {project_name}
   Version: {version}""")

    if dapp_type == "Pynithy":
        import ethernity_cloud_sdk_py.commands.pynithy.build as buildScript

        try:
            buildScript.main()
            print(
                """
Build process was successful! You can now proceed to publish by running:

    ecld-publish
"""
            )
        except Exception as e:
            print(f"Error running the build script: {e}")
            exit(1)
    else:
        print("Something went wrong")
        exit(1)


if __name__ == "__main__":
    main()
