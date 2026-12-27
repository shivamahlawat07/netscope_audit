#!/usr/bin/env bash
set -euo pipefail

# NetScope Audit — Cross-distro automated installer
# Installs system deps, optional scanners into ~/.local/share/netscope-tools + ~/.local/bin,
# sets up .venv with `pip install -e .`, and links `netscope` into ~/.local/bin.

SKIP_ZAP=0
for arg in "$@"; do
    case "${arg}" in
        --skip-zap)
            SKIP_ZAP=1
            ;;
        -h|--help)
            cat <<'USAGE'
Usage: ./install.sh [--skip-zap]

Options:
  --skip-zap   Skip installing OWASP ZAP via Flatpak (~240 MB download).
  -h, --help   Show this help message.
USAGE
            exit 0
            ;;
        *)
            echo "Unknown option: ${arg}" >&2
            echo "Use --help for usage." >&2
            exit 1
            ;;
    esac
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TOOLS_DIR="${HOME}/.local/share/netscope-tools"
BIN_DIR="${HOME}/.local/bin"

mkdir -p "${TOOLS_DIR}" "${BIN_DIR}"
export PATH="${BIN_DIR}:${PATH}"

info() { printf '\033[1;34m[NetScope]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[Warning]\033[0m %s\n' "$*"; }

# ---------------- 1. System Packages ----------------
install_system_packages() {
    if command -v dnf >/dev/null 2>&1; then
        info "Detected dnf (Fedora/RHEL). Installing core dependencies..."
        sudo dnf install -y python3 nmap git curl unzip ruby ruby-devel perl perl-Net-SSLeay perl-XML-Writer polkit libpcap || warn "Some dnf packages failed to install."
        sudo dnf install -y rubygem-addressable rubygem-json || true
        if ! command -v nikto >/dev/null 2>&1; then
            sudo dnf install -y nikto || warn "nikto package unavailable in enabled dnf repos; will fall back to GitHub clone."
        fi
    elif command -v apt-get >/dev/null 2>&1; then
        info "Detected apt-get (Ubuntu/Debian/Kali). Installing core dependencies..."
        sudo apt-get update
        sudo apt-get install -y python3 python3-venv nmap git curl unzip ruby ruby-dev perl libnet-ssleay-perl libxml-writer-perl libpcap0.8 || warn "Some apt packages failed to install."
        sudo apt-get install -y ruby-addressable ruby-json || true
        if ! command -v pkexec >/dev/null 2>&1; then
            sudo apt-get install -y polkitd pkexec || sudo apt-get install -y policykit-1 || warn "Could not install polkit/pkexec automatically."
        fi
        if ! command -v nikto >/dev/null 2>&1; then
            sudo apt-get install -y nikto || warn "nikto package unavailable in apt repos; will fall back to GitHub clone."
        fi
        if ! command -v whatweb >/dev/null 2>&1; then
            sudo apt-get install -y whatweb || true
        fi
    elif command -v pacman >/dev/null 2>&1; then
        info "Detected pacman (Arch Linux). Installing core dependencies..."
        sudo pacman -S --needed --noconfirm python nmap git curl unzip ruby perl perl-net-ssleay perl-xml-writer polkit libpcap || warn "Some pacman packages failed to install."
        sudo pacman -S --needed --noconfirm ruby-addressable || true
        if ! command -v nikto >/dev/null 2>&1; then
            sudo pacman -S --needed --noconfirm nikto || warn "nikto not in enabled pacman repos; will fall back to GitHub clone."
        fi
    else
        warn "Unsupported package manager (expected dnf, apt-get, or pacman). Please install python3, nmap, nikto, git, curl, unzip, ruby, perl, perl-Net-SSLeay, and polkit manually."
    fi
}

# ---------------- 2. testssl.sh ----------------
install_testssl() {
    if command -v testssl.sh >/dev/null 2>&1 || command -v testssl >/dev/null 2>&1; then
        info "testssl.sh already available."
        return
    fi
    local dest="${TOOLS_DIR}/testssl.sh"
    if [[ -d "${dest}/.git" ]]; then
        info "Updating existing testssl.sh clone..."
        git -C "${dest}" pull --ff-only || true
    else
        info "Cloning testssl.sh into ${dest}..."
        git clone --depth 1 https://github.com/drwetter/testssl.sh.git "${dest}"
    fi
    chmod +x "${dest}/testssl.sh"
    ln -sf "${dest}/testssl.sh" "${BIN_DIR}/testssl.sh"
}

# ---------------- 3. WhatWeb (wrapper + Ruby gems) ----------------
install_whatweb() {
    local dest="${TOOLS_DIR}/WhatWeb"
    local wrapper="${BIN_DIR}/whatweb"

    # Keep distro package only if it is NOT our local clone/wrapper and actually runs cleanly
    if command -v whatweb >/dev/null 2>&1; then
        local existing
        existing="$(command -v whatweb)"
        if [[ "${existing}" != "${wrapper}" && ! -L "${existing}" ]]; then
            if whatweb --version >/dev/null 2>&1; then
                info "Distro WhatWeb already available and working (${existing})."
                return
            fi
        fi
    fi

    if [[ -d "${dest}/.git" ]]; then
        info "Updating existing WhatWeb clone..."
        git -C "${dest}" pull --ff-only || true
    else
        info "Cloning WhatWeb into ${dest}..."
        git clone --depth 1 https://github.com/urbanadventurer/WhatWeb.git "${dest}"
    fi

    # Ensure required Ruby gems (addressable, json) are available without unnecessary native builds
    for gem_name in addressable json; do
        if ! ruby -e "require '${gem_name}'" >/dev/null 2>&1; then
            info "Installing missing Ruby gem for WhatWeb: ${gem_name}..."
            if command -v gem >/dev/null 2>&1; then
                gem install --user-install --no-document "${gem_name}" || warn "gem install ${gem_name} failed."
            fi
        fi
    done
    if ! ruby -e "require 'addressable'; require 'json'" >/dev/null 2>&1 && command -v bundle >/dev/null 2>&1; then
        (cd "${dest}" && bundle install --path vendor/bundle) || warn "bundle install failed for WhatWeb."
    fi

    # Idempotently patch WhatWeb for modern Ruby (frozen DEFAULT_PARAMS) & closed-stream IOError
    patch_whatweb "${dest}"

    chmod +x "${dest}/whatweb"
    rm -f "${wrapper}"
    cat > "${wrapper}" <<EOF
#!/usr/bin/env bash
exec ruby "${dest}/whatweb" "\$@"
EOF
    chmod 0755 "${wrapper}"
    info "Installed WhatWeb wrapper at ${wrapper}"
}

patch_whatweb() {
    local dest="$1"
    python3 - "${dest}" <<'PY'
from pathlib import Path
import sys

root = Path(sys.argv[1])

target_rb = root / "lib" / "target.rb"
if target_rb.exists():
    text = target_rb.read_text(encoding="utf-8")
    old = "OpenSSL::SSL::SSLContext::DEFAULT_PARAMS[:ciphers] = 'TLSv1:TLSv1.1:TLSv1.2:SSLv3:SSLv2'"
    new = (
        "ssl_params = OpenSSL::SSL::SSLContext::DEFAULT_PARAMS.dup\n"
        "        ssl_params[:ciphers] = 'TLSv1:TLSv1.1:TLSv1.2:SSLv3:SSLv2'\n"
        "        http.ciphers = ssl_params[:ciphers] if http.respond_to?(:ciphers=)"
    )
    if old in text:
        target_rb.write_text(text.replace(old, new), encoding="utf-8")
        print("[NetScope] Patched WhatWeb lib/target.rb (duplicated frozen DEFAULT_PARAMS)")

logging_rb = root / "lib" / "logging.rb"
if logging_rb.exists():
    text = logging_rb.read_text(encoding="utf-8")
    updated = text
    old_close = "  def close\n    flush_buffer # Ensure all buffered output is written\n    @f.close unless @f.class == IO\n  end"
    new_close = "  def close\n    flush_buffer # Ensure all buffered output is written\n    @f.close unless @f.nil? || @f.closed? || @f.class == IO\n  end"
    if old_close in updated:
        updated = updated.replace(old_close, new_close)
    old_flush = "  def flush_buffer_unsafe\n    return if @buffer.empty?"
    new_flush = "  def flush_buffer_unsafe\n    return if @buffer.empty? || @f.nil? || @f.closed?"
    if old_flush in updated:
        updated = updated.replace(old_flush, new_flush)
    old_write = "    @mutex.synchronize do\n      @buffer << content"
    new_write = "    @mutex.synchronize do\n      return if @f.nil? || @f.closed?\n      @buffer << content"
    if old_write in updated:
        updated = updated.replace(old_write, new_write)
    if updated != text:
        logging_rb.write_text(updated, encoding="utf-8")
        print("[NetScope] Patched WhatWeb lib/logging.rb (guarded closed stream writes)")
PY
}

# ---------------- 4. Nikto (distro or GitHub fallback wrapper) ----------------
install_nikto() {
    local dest="${TOOLS_DIR}/nikto"
    local wrapper="${BIN_DIR}/nikto"

    if command -v nikto >/dev/null 2>&1; then
        local existing
        existing="$(command -v nikto)"
        if [[ "${existing}" != "${wrapper}" ]]; then
            info "Nikto already available (${existing})."
            return
        fi
    fi

    if ! perl -MNet::SSLeay -e '1' >/dev/null 2>&1; then
        warn "Perl module Net::SSLeay is missing — HTTPS scans in Nikto require perl-Net-SSLeay / libnet-ssleay-perl."
    fi
    if ! perl -MXML::Writer -e '1' >/dev/null 2>&1; then
        info "Installing pure-Perl XML::Writer locally for Nikto..."
        local perl_lib="${TOOLS_DIR}/nikto-perl5/lib/perl5"
        local tmp_perl
        tmp_perl="$(mktemp -d)"
        local dl_url
        dl_url="$(curl -fsSL https://fastapi.metacpan.org/v1/release/XML-Writer | python3 -c 'import json,sys; print(json.load(sys.stdin).get("download_url",""))' || true)"
        if [[ -n "${dl_url}" ]]; then
            curl -fsSL -o "${tmp_perl}/XML-Writer.tar.gz" "${dl_url}" && \
            tar -xzf "${tmp_perl}/XML-Writer.tar.gz" -C "${tmp_perl}" && \
            mkdir -p "${perl_lib}/XML" && \
            cp "${tmp_perl}"/XML-Writer-*/Writer.pm "${perl_lib}/XML/Writer.pm" || \
            warn "Could not fetch XML::Writer automatically; install perl-XML-Writer / libxml-writer-perl."
        else
            warn "Perl module XML::Writer is missing — Nikto requires perl-XML-Writer / libxml-writer-perl."
        fi
        rm -rf "${tmp_perl}"
    fi

    if [[ -d "${dest}/.git" ]]; then
        info "Updating existing Nikto clone..."
        git -C "${dest}" pull --ff-only || true
    else
        info "Cloning Nikto from GitHub into ${dest}..."
        git clone --depth 1 https://github.com/sullo/nikto.git "${dest}"
    fi

    rm -f "${wrapper}"
    cat > "${wrapper}" <<EOF
#!/usr/bin/env bash
if [[ -d "${TOOLS_DIR}/nikto-perl5/lib/perl5" ]]; then
    exec perl -I"${TOOLS_DIR}/nikto-perl5/lib/perl5" "${dest}/program/nikto.pl" "\$@"
fi
exec perl "${dest}/program/nikto.pl" "\$@"
EOF
    chmod 0755 "${wrapper}"
    info "Installed Nikto wrapper at ${wrapper}"
}

# ---------------- 5. Nuclei ----------------
install_nuclei() {
    if command -v nuclei >/dev/null 2>&1; then
        info "Nuclei already available."
        return
    fi
    local raw_arch
    raw_arch="$(uname -m)"
    local arch=""
    case "${raw_arch}" in
        x86_64|amd64)
            arch="amd64"
            ;;
        aarch64|arm64)
            arch="arm64"
            ;;
        *)
            warn "Unsupported CPU architecture '${raw_arch}' for prebuilt Nuclei release; skipping."
            return
            ;;
    esac

    info "Fetching latest Nuclei Linux (${arch}) release metadata from GitHub..."
    local api_url="https://api.github.com/repos/projectdiscovery/nuclei/releases/latest"
    local download_url
    download_url="$(curl -fsSL "${api_url}" | python3 -c '
import json, sys
arch = sys.argv[1]
data = json.load(sys.stdin)
for asset in data.get("assets", []):
    name = asset.get("name", "")
    if f"_linux_{arch}.zip" in name and "checksums" not in name.lower():
        print(asset.get("browser_download_url", ""))
        break
' "${arch}" || true)"

    if [[ -z "${download_url}" ]]; then
        warn "Could not locate Nuclei linux_${arch} release asset; skipping."
        return
    fi

    local tmp_dir
    tmp_dir="$(mktemp -d)"
    trap 'rm -rf "${tmp_dir}"' RETURN

    info "Downloading ${download_url}..."
    curl -fsSL -o "${tmp_dir}/nuclei.zip" "${download_url}"
    unzip -qo "${tmp_dir}/nuclei.zip" -d "${tmp_dir}"
    if [[ -f "${tmp_dir}/nuclei" ]]; then
        install -m 0755 "${tmp_dir}/nuclei" "${BIN_DIR}/nuclei"
        info "Updating Nuclei templates..."
        "${BIN_DIR}/nuclei" -update-templates || warn "Nuclei template update failed (you can run 'nuclei -update-templates' later)."
    else
        warn "Downloaded archive did not contain 'nuclei' binary."
    fi
    rm -rf "${tmp_dir}"
    trap - RETURN
}

# ---------------- 6. OWASP ZAP (optional Flatpak) ----------------
install_zap() {
    if [[ "${SKIP_ZAP}" -eq 1 ]]; then
        info "Skipping OWASP ZAP installation (--skip-zap)."
        return
    fi
    if command -v zap.sh >/dev/null 2>&1; then
        info "OWASP ZAP (zap.sh) already available."
        return
    fi
    if command -v flatpak >/dev/null 2>&1; then
        if flatpak info org.zaproxy.ZAP >/dev/null 2>&1; then
            info "OWASP ZAP Flatpak already installed."
            return
        fi
        info "Installing OWASP ZAP from Flathub (org.zaproxy.ZAP)..."
        flatpak remote-add --if-not-exists flathub https://flathub.org/repo/flathub.flatpakrepo || true
        flatpak install -y flathub org.zaproxy.ZAP || warn "Failed to install org.zaproxy.ZAP via Flatpak."
    else
        warn "flatpak not found and zap.sh missing. Install Flatpak or OWASP ZAP manually (or rerun with --skip-zap)."
    fi
}

# ---------------- 7. Python venv & Editable Install ----------------
setup_python_env() {
    info "Setting up Python virtual environment in ${SCRIPT_DIR}/.venv..."
    if [[ ! -d "${SCRIPT_DIR}/.venv" ]]; then
        python3 -m venv "${SCRIPT_DIR}/.venv"
    fi
    "${SCRIPT_DIR}/.venv/bin/pip" install --upgrade pip
    "${SCRIPT_DIR}/.venv/bin/pip" install -e "${SCRIPT_DIR}"
    ln -sf "${SCRIPT_DIR}/.venv/bin/netscope" "${BIN_DIR}/netscope"
}

# ---------------- 8. PATH Update ----------------
ensure_local_bin_in_path() {
    local export_line='export PATH="$HOME/.local/bin:$PATH"'
    for rc_file in "${HOME}/.bashrc" "${HOME}/.zshrc"; do
        if [[ -f "${rc_file}" ]] && ! grep -q '\.local/bin' "${rc_file}"; then
            printf '\n# Added by NetScope Audit installer\n%s\n' "${export_line}" >> "${rc_file}"
            info "Added ~/.local/bin to ${rc_file}"
        fi
    done
}

# ---------------- 9. Summary Table ----------------
print_summary() {
    echo ""
    echo "================ NetScope Audit Setup Summary ================"
    for tool_label in "netscope" "nmap" "pkexec" "nuclei" "nikto" "whatweb"; do
        if command -v "${tool_label}" >/dev/null 2>&1; then
            printf '  %-14s [OK]      %s\n' "${tool_label}" "$(command -v "${tool_label}")"
        else
            printf '  %-14s [MISSING]\n' "${tool_label}"
        fi
    done

    if command -v testssl.sh >/dev/null 2>&1; then
        printf '  %-14s [OK]      %s\n' "testssl.sh" "$(command -v testssl.sh)"
    elif command -v testssl >/dev/null 2>&1; then
        printf '  %-14s [OK]      %s\n' "testssl.sh" "$(command -v testssl)"
    else
        printf '  %-14s [MISSING]\n' "testssl.sh"
    fi

    if command -v zap.sh >/dev/null 2>&1; then
        printf '  %-14s [OK]      %s\n' "zap" "$(command -v zap.sh)"
    elif command -v flatpak >/dev/null 2>&1 && flatpak info org.zaproxy.ZAP >/dev/null 2>&1; then
        printf '  %-14s [OK]      flatpak:org.zaproxy.ZAP\n' "zap"
    else
        printf '  %-14s [MISSING]\n' "zap"
    fi
    echo "=============================================================="
    echo "Launch NetScope Audit anytime with:  netscope"
    echo "(Restart your shell or run 'source ~/.bashrc' if ~/.local/bin was just added to PATH.)"
}

install_system_packages
install_testssl
install_whatweb
install_nikto
install_nuclei
install_zap
setup_python_env
ensure_local_bin_in_path
print_summary
