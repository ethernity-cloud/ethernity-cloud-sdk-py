"""The services of an order's compose. A node runs the services of an order,
las, etny-securelock and etny-trustedzone (an -unsafe network's compose holds
no las), and no other: the compose ecld-publish writes holds the SDK's own
services alone, and ecld-build builds no image for a service of the project.
A project's src/serverless/svc is neither built nor published; ecld-build and
ecld-publish each print SVC_NOTICE once for it and go on without it."""
from pathlib import Path

# The folder of a project's own services, from the project's root.
SVC_DIR = Path("src") / "serverless" / "svc"

SVC_NOTICE = ("Notice: the services of src/serverless/svc are not built or published. A node runs the services "
              "of an order (las, etny-securelock and etny-trustedzone) and no other, so {command} goes on "
              "without them.")


def svc_notice(project_root, command):
    """Prints SVC_NOTICE for `command` where `project_root` holds
    src/serverless/svc; answers whether it does."""
    if not (Path(project_root) / SVC_DIR).is_dir():
        return False
    print(SVC_NOTICE.format(command=command))
    return True
