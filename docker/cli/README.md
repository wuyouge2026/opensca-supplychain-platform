# OpenSCA Linux CLI

Place the real Linux `opensca-cli` executable at `docker/cli/opensca-cli` before building the scanner image.

The current file is a placeholder so Docker Desktop bind mounts and image builds are stable. When the real Linux binary is present, the scanner container entrypoint automatically sets `OPEN_SCA_CLI_PATH=/opt/opensca/bin/opensca-cli`.

If you keep using the Windows `opensca-cli` in the repository root, it is mounted at `/opt/opensca/windows/opensca-cli` for reference only and is not executed by default inside Linux containers.
