# OpenSCA Linux CLI

Place the real Linux `opensca-cli` executable at `docker/cli/opensca-cli` before building the scanner image.

The current file is a placeholder so Docker Desktop bind mounts and image builds are stable. When the real Linux binary is present, the scanner container entrypoint automatically sets `OPEN_SCA_CLI_PATH=/opt/opensca/bin/opensca-cli`.

If you keep using the Windows `opensca-cli` in the repository root, it is mounted at `/opt/opensca/windows/opensca-cli` for reference only and is not executed by default inside Linux containers.

The scanner runtime image also installs Trivy, Semgrep, and OSV-Scanner during `docker build`. SpringBoot passes their default container paths to scanner tasks:

- `SCANNER_TRIVY_PATH=/usr/local/bin/trivy`
- `SCANNER_SEMGREP_PATH=/usr/local/bin/semgrep`
- `SCANNER_OSVSCANNER_PATH=/usr/local/bin/osv-scanner`

If image build network access is restricted, keep the paths empty or override them with mounted binaries in `docker-compose.yml`.
