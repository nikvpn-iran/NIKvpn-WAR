#!/bin/sh
# Install only this project's verified release; engines are supplied separately.
set -eu
umask 077
LC_ALL=C
export LC_ALL
unset UNZIP UNZIPOPT ZIPINFO ZIPINFOOPT

fail() { printf 'خطا: %s\n' "$*" >&2; exit 1; }
usage() {
    cat <<'HELP'
نصب nikvpn-war برای Linux و macOS (amd64 / arm64)
  sh install.sh [--version TAG] [--dir DIRECTORY] [--run]
  sh install.sh --system [--version TAG]

  --version TAG   نسخهٔ مشخص مانند v0.1.0؛ پیش‌فرض: latest
  --dir DIRECTORY پوشهٔ نصب قابل‌حمل؛ داده‌ها در زیرپوشهٔ data حفظ می‌شوند
  --run           اجرای قابل‌حمل در همین ترمینال پس از نصب
  --system        فقط Linux با systemd و دسترسی root؛ نصب با اسکریپت آفلاین بسته
  --help          نمایش راهنما

پیش‌فرض بدون sudo: ~/.local/share/nikvpn-war در Linux (یا XDG_DATA_HOME)،
و ~/Library/Application Support/nikvpn-war در macOS.
این نصب‌کننده موتورهای خارجی دریافت نمی‌کند و فایروال، مسیرها یا DNS را تغییر نمی‌دهد.
HELP
}

version=latest
install_dir=
system=0
run=0
seen_version=0
seen_dir=0
while [ "$#" -gt 0 ]; do
    case "$1" in
        --help) usage; exit 0 ;;
        --version|--dir)
            option=$1
            [ "$#" -ge 2 ] && [ -n "$2" ] || fail "مقدار $option لازم است."
            case "$2" in --*) fail "مقدار $option معتبر نیست." ;; esac
            if [ "$option" = --version ]; then
                [ "$seen_version" = 0 ] || fail 'گزینهٔ --version تکراری است.'
                version=$2; seen_version=1
            else
                [ "$seen_dir" = 0 ] || fail 'گزینهٔ --dir تکراری است.'
                install_dir=$2; seen_dir=1
            fi
            shift 2 ;;
        --system) [ "$system" = 0 ] || fail 'گزینهٔ --system تکراری است.'; system=1; shift ;;
        --run) [ "$run" = 0 ] || fail 'گزینهٔ --run تکراری است.'; run=1; shift ;;
        *) fail "گزینهٔ ناشناخته: $1 (راهنما: --help)" ;;
    esac
done
[ "$system" = 0 ] || { [ "$seen_dir" = 0 ] && [ "$run" = 0 ]; } || fail '--system با --dir یا --run قابل ترکیب نیست.'
[ "${#version}" -le 128 ] || fail 'برچسب نسخه بیش از حد بلند است.'
case "$version" in *[!0-9A-Za-z.+-]*) fail 'برچسب نسخه معتبر نیست؛ نمونه: v0.1.0' ;; esac
if [ "$version" != latest ]; then
    printf '%s\n' "$version" | grep -Eq '^v?[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z]+([.-][0-9A-Za-z]+)*)?(\+[0-9A-Za-z]+([.-][0-9A-Za-z]+)*)?$' || fail 'برچسب نسخه معتبر نیست؛ نمونه: v0.1.0'
fi

case "$(uname -s)" in
    Linux) platform=linux ;;
    Darwin) platform=darwin ;;
    *) fail 'سیستم‌عامل پشتیبانی نمی‌شود؛ فقط Linux و macOS.' ;;
esac
case "$(uname -m)" in
    x86_64|amd64) arch=amd64 ;;
    aarch64|arm64) arch=arm64 ;;
    *) fail 'معماری پشتیبانی نمی‌شود؛ فقط amd64 و arm64.' ;;
esac
for tool in curl unzip awk mktemp; do
    command -v "$tool" >/dev/null 2>&1 || fail "ابزار لازم پیدا نشد: $tool"
done
if command -v sha256sum >/dev/null 2>&1; then
    hash_tool=sha256sum
elif command -v shasum >/dev/null 2>&1; then
    hash_tool=shasum
else
    fail 'برای بررسی SHA256 به sha256sum یا shasum نیاز است.'
fi
if [ "$system" = 1 ]; then
    [ "$platform" = linux ] || fail '--system فقط برای Linux با systemd است.'
    [ "$(id -u)" = 0 ] || fail '--system به root نیاز دارد؛ نصب پیش‌فرض بدون root است.'
    for tool in systemctl sha256sum install useradd; do
        command -v "$tool" >/dev/null 2>&1 || fail "ابزار لازم برای نصب سیستمی پیدا نشد: $tool"
    done
    systemctl show-environment >/dev/null 2>&1 || fail 'systemd فعال و قابل دسترس نیست؛ از نصب قابل‌حمل استفاده کنید.'
fi

work_dir=
cleanup() { if [ -n "$work_dir" ]; then rm -rf -- "$work_dir"; fi; }
trap cleanup 0
trap 'fail "نصب متوقف شد."' HUP INT TERM
work_dir=$(mktemp -d "${TMPDIR:-/tmp}/nikvpn-war.XXXXXXXX") || fail 'ساخت پوشهٔ موقت خصوصی ممکن نشد.'
package=nikvpn-war-$platform-$arch
asset=$package.zip
base=https://github.com/nikvpn-iran/nikvpn-war/releases
if [ "$version" = latest ]; then base=$base/latest/download; else base=$base/download/$version; fi
download() {
    # -q must be first: never read a user's curlrc, including insecure TLS options.
    curl -q --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
        --connect-timeout 15 --max-time 300 --max-filesize "$3" \
        --output "$2" "$base/$1" || fail "دریافت $1 از انتشار رسمی ناموفق بود."
}
printf 'دریافت و بررسی بستهٔ %s (%s)…\n' "$package" "$version"
download SHA256SUMS "$work_dir/SHA256SUMS" 1048576
expected=$(awk -v asset="$asset" '
    { sub(/\r$/, ""); file=$2; sub(/^\*/, "", file) }
    file == asset {
        count++; hash=tolower($1)
        if (NF != 2 || length(hash) != 64 || hash !~ /^[0-9a-f]+$/) bad=1
    }
    END { if (count != 1 || bad) exit 1; print hash }
' "$work_dir/SHA256SUMS") || fail 'در SHA256SUMS باید دقیقاً یک جمع معتبر برای همین ZIP وجود داشته باشد.'
archive=$work_dir/$asset
download "$asset" "$archive" 268435456
if [ "$hash_tool" = sha256sum ]; then
    actual=$(sha256sum < "$archive") || fail 'محاسبهٔ SHA256 ناموفق بود.'
else
    actual=$(shasum -a 256 < "$archive") || fail 'محاسبهٔ SHA256 ناموفق بود.'
fi
[ "${actual%% *}" = "$expected" ] || fail 'جمع SHA256 بسته مطابقت ندارد؛ هیچ فایلی نصب نشد.'

# A fixed allowlist rejects absolute/traversing names, backslashes and user data.
unzip -Z1 "$archive" > "$work_dir/entries" || fail 'خواندن فهرست ZIP ناموفق بود.'
awk -v root="$package/" -v platform="$platform" '
    {
        name=$0
        if (index(name, root) != 1 || seen[name]++ || ++count > 32) exit 1
        file=substr(name, length(root)+1)
        if (file == "" || file == "docs/" || file == "docs/images/" || file == "scripts/") next
        if (file == substr(root, 1, length(root)-1)) binary=1
        else if (file == "SHA256SUMS") manifest=1
        else if (file == "scripts/install-linux.sh" && platform == "linux") installer=1
        else if (file != "README.md" && file != "LICENSE" && file != "THIRD_PARTY.md" && file != "THIRD-PARTY-LICENSES.txt" &&
                 file != "scripts/install.sh" && file != "scripts/install.ps1" &&
                 file != "docs/OPERATIONS.fa.md" && file != "docs/CAPABILITIES.md" && file != "docs/SECURITY.md" &&
                 file != "docs/API.md" && file != "docs/VALIDATION.md" && file != "docs/images/dashboard.png") exit 1
    }
    END { if (!binary || !manifest || (platform == "linux" && !installer)) exit 1 }
' "$work_dir/entries" || fail 'مسیر ناامن، تکراری یا خارج از ساختار مجاز در ZIP وجود دارد.'

# Info-ZIP is available on macOS and through Linux unzip packages. Check types
# before extraction: symlinks, devices, special permission bits and encryption fail.
unzip -Z -l "$archive" > "$work_dir/metadata" || fail 'خواندن مشخصات ZIP ناموفق بود.'
awk '
    NR == FNR { names[$0]=1; expected++; next }
    /^Archive: / || /^Zip file size: / || /^[0-9]+ files?,/ { next }
    {
        if (NF != 10 || $1 !~ /^[-d][rwx-]+$/ || $5 !~ /^[bt]/ || !($10 in names) || seen[$10]++) bad=1
        if (($1 ~ /^d/) != ($10 ~ /\/$/) || $4 !~ /^[0-9]+$/) bad=1
        size += $4; count++
    }
    END { if (bad || count != expected || size > 268435456) exit 1 }
' "$work_dir/entries" "$work_dir/metadata" || fail 'نوع فایل یا اندازهٔ ZIP امن نیست؛ پیوند نمادین مجاز نیست.'
mkdir "$work_dir/extracted" || fail 'ساخت پوشهٔ استخراج ناموفق بود.'
unzip -q -n "$archive" -d "$work_dir/extracted" </dev/null || fail 'استخراج ZIP ناموفق بود.'
bundle=$work_dir/extracted/$package
[ -f "$bundle/$package" ] && [ ! -L "$bundle/$package" ] && [ -f "$bundle/SHA256SUMS" ] || fail 'بستهٔ استخراج‌شده ناقص است.'

if [ "$system" = 1 ]; then
    sh "$bundle/scripts/install-linux.sh" || fail 'نصب سرویس سیستمی ناموفق بود.'
    printf 'نصب سیستمی انجام شد. نشانی پنل: http://127.0.0.1:8787\nداده‌های قبلی در /var/lib/nikvpn-war حفظ می‌شوند.\n'
    exit 0
fi

if [ -z "$install_dir" ]; then
    [ -n "${HOME:-}" ] || fail 'HOME مشخص نیست؛ از --dir استفاده کنید.'
    if [ "$platform" = darwin ]; then install_dir=$HOME/Library/Application\ Support/nikvpn-war
    else install_dir=${XDG_DATA_HOME:-$HOME/.local/share}/nikvpn-war; fi
fi
case "$install_dir" in /*) ;; *) install_dir=$PWD/$install_dir ;; esac
while [ "$install_dir" != / ] && [ "${install_dir%/}" != "$install_dir" ]; do install_dir=${install_dir%/}; done
[ "$install_dir" != / ] && [ ! -L "$install_dir" ] || fail 'پوشهٔ نصب نباید ریشه یا پیوند نمادین باشد.'
mkdir -p -- "$install_dir" || fail 'ساخت پوشهٔ نصب ممکن نشد؛ از --dir با مسیر قابل نوشتن استفاده کنید.'
install_dir=$(CDPATH='' cd -- "$install_dir" && pwd -P) || fail 'تعیین مسیر نصب ناموفق بود.'
for subdir in data releases; do
    [ ! -L "$install_dir/$subdir" ] || fail "زیرپوشهٔ $subdir نباید پیوند نمادین باشد."
    mkdir -p -- "$install_dir/$subdir" || fail "ساخت زیرپوشهٔ $subdir ناموفق بود."
done
data_dir=$install_dir/data
# Each installation gets a fresh destination. Existing releases/data are untouched.
app_dir=$(mktemp -d "$install_dir/releases/$version-$platform-$arch.XXXXXXXX") || fail 'ساخت پوشهٔ نسخهٔ جدید ناموفق بود.'
cp -R "$bundle/." "$app_dir/" || fail 'کپی بسته ناموفق بود؛ داده‌های قبلی حفظ شده‌اند.'
chmod 700 "$app_dir/$package" || fail 'تنظیم مجوز اجرا ناموفق بود.'
cleanup
work_dir=
printf 'نصب تأییدشده انجام شد: %s\nداده‌ها (محفوظ هنگام به‌روزرسانی): %s\nفرمان اجرا:\n' "$app_dir" "$data_dir"
quote() { printf "'"; printf '%s' "$1" | sed "s/'/'\\\\''/g"; printf "'"; }
quote "$app_dir/$package"
printf ' serve --listen 127.0.0.1:8787 --data '
quote "$data_dir"
printf '\nپنل پس از اجرا: http://127.0.0.1:8787\n'
if [ "$run" = 1 ]; then
    "$app_dir/$package" serve --listen 127.0.0.1:8787 --data "$data_dir" || fail 'اجرای برنامه ناموفق بود؛ فرمان بالا را بررسی کنید.'
fi
