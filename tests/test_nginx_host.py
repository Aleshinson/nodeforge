"""Item 9 beyond the container: nginx installed as a package on the host goes to nginx.org, SCTP is disabled,
the menu item runs every part, the audit offers the fixes. Real Bash, stubbed system."""
import unittest

from test_install import BashCase, NL, put, values


ENV = '''
D="$(cd "$1" && pwd)"; LOG="$D/log"
NGINX_TARGET=1.30.7
NGINX_ETC="$D/etc/nginx"
NGINX_ORG_LIST="$D/apt/nginx.list"; NGINX_ORG_PIN="$D/apt/99nginx"; NGINX_ORG_KEYRING="$D/keyrings/nginx.gpg"
NGINX_BAK_ROOT="$D/bak"
SCTP_MODPROBE_DIR="$D/modprobe.d"; SCTP_CONF="$D/modprobe.d/disable-sctp.conf"; SCTP_SYS="$D/sys"
'''

# The running nginx version lives in $D/ver and follows what apt "installs".
STUBS = r'''
_nginx_host_bin() { if [ -s "$D/ver" ]; then echo nginx; fi; }
nginx() {
  case "$1" in
    -v) echo "nginx version: ${FLAVOR:-nginx}/$(cat "$D/ver")${VSUFFIX:-}" >&2 ;;
    -t) [ -z "${NGINX_T_FAIL:-}" ] ;;
    -T) find "$NGINX_ETC" -type f -name '*.conf' | sort | while read -r f; do echo "# configuration file $f:"; cat "$f"; done ;;
  esac
}
_nginx_host_pkg() { echo "${PKG-nginx-core}"; }
_nginx_host_patched() { [ -n "${PATCHED:-}" ]; }
_nginx_os() { echo "${OS_ID:-ubuntu} ${CODE:-noble}"; }
confirm() { echo "confirm: $1" >> "$LOG"; [ -z "${NO:-}" ]; }
wait_for_apt() { :; }
sleep() { :; }
apt-mark() {
  echo "apt-mark $*" >> "$LOG"
  if [ "$1" = showhold ]; then printf '%s\n' ${HELD:-}; fi
}
dpkg-query() {
  printf 'ii  nginx=1.24.0-2ubuntu7\nii  nginx-core=1.24.0-2ubuntu7\nii  libnginx-mod-stream=1.24.0-2ubuntu7\nii  curl=8.5.0-2\nrc  nginx-extras=1.18.0\n'
}
apt-get() {
  echo "apt-get $*" >> "$LOG"
  case "$1" in
    download)
      case "$3" in *"~"*) if [ -n "${NO_DEB:-}" ]; then return 100; fi ;; esac
      : > "${3%%=*}_${3#*=}_amd64.deb" ;;
    -s)
      case "$3" in nginx=*)
        echo "Inst nginx (${3#nginx=} nginx.org)"
        echo "Remv nginx-core [1.24.0-2ubuntu7]"; echo "Remv libnginx-mod-stream [1.24.0-2ubuntu7]" ;;
      esac
      if [ -n "${EXTRA_REMV:-}" ]; then echo "Remv ${EXTRA_REMV} [1.0]"; fi ;;
  esac
}
_nginx_org_key() { echo "key" >> "$LOG"; [ -z "${KEY_FAIL:-}" ] || return 1; mkdir -p "${NGINX_ORG_KEYRING%/*}"; : > "$NGINX_ORG_KEYRING"; }
_cve_update_list() { echo "update $1" >> "$LOG"; if [ -n "${REPO_FAIL:-}" ]; then echo "E: no Release file"; return 1; fi; }
_cve_apt_update() { echo "apt-update" >> "$LOG"; }
_nginx_pkg_candidate() { if [ -e "$NGINX_ORG_LIST" ]; then echo "${CAND:-1.30.7-1~noble}"; else echo "${DCAND:-}"; fi; }
_nginx_distro_fixed() { echo "distro-check $1=$2" >> "$LOG"; [ -n "${DFIXED:-}" ]; }
# Package versions follow $D/ver; $D/distro marks the fixed distribution build.
_nginx_pkg_version() {
  local v; v="$(cat "$D/ver")"
  if [ "$v" = 1.24.0 ]; then
    if [ -e "$D/distro" ]; then echo 1.24.0-2ubuntu7.20; else
      case "$1" in nginx|nginx-core|libnginx-mod-stream) echo 1.24.0-2ubuntu7 ;; esac; fi
  elif [ "$1" = nginx ]; then echo "${v}-1~noble"; fi
  true
}
_nginx_deb_etc_files() { for f in nginx.conf mime.types conf.d/default.conf modules; do echo "$f"; done; }
tar() { if [ "$1" = xzf ] && [ -n "${TAR_FAIL:-}" ]; then return 2; fi; command tar "$@"; }
_nginx_pretest() {
  echo "pretest ${1##*/}" >> "$LOG"
  if grep -rqsE '^[[:space:]]*more_[a-z_]+_headers' "$NGINX_ETC"; then
    echo 'nginx: [emerg] unknown directive "more_clear_headers" in /etc/nginx/ghost.conf:3'; return 1
  fi
  if [ -n "${PRETEST_FAIL:-}" ]; then echo 'nginx: [emerg] unknown directive "geoip2"'; return 1; fi
}
_sysupd_apt() {
  echo "apt $*" >> "$LOG"
  case "$*" in
    "install --allow-downgrades"*) echo 1.24.0 > "$D/ver"; rm -f "$D/distro" ;;
    "install --only-upgrade"*) if [ -n "${INSTALL_FAIL:-}" ]; then return 100; fi; : > "$D/distro" ;;
    "install nginx="*)
      if [ -n "${INSTALL_FAIL:-}" ]; then return 100; fi
      v="${2#nginx=}"; echo "${v%%-*}" > "$D/ver"
      # Like dpkg with untouched conffiles: the package puts its own over them.
      echo "user nginx; include /etc/nginx/conf.d/*.conf;" > "$NGINX_ETC/nginx.conf"
      echo "types { text/html html; }" > "$NGINX_ETC/mime.types"
      echo "server { listen 80; server_name localhost; }" > "$NGINX_ETC/conf.d/default.conf" ;;
  esac
}
systemctl() { echo "systemctl $*" >> "$LOG"; if [ "$1" = is-active ]; then [ -z "${DEAD:-}" ]; fi; }
curl() { if [ -n "${WORSE:-}" ] && { [ -e "$D/distro" ] || [ "$(cat "$D/ver")" != 1.24.0 ]; }; then printf 502; else printf 200; fi; }
'''

NGINX_CONF = NL.join([
    "user www-data;",
    "include /etc/nginx/modules-enabled/*.conf;",
    "http {",
    "    server { listen 443 ssl; server_name a.example.org b.example.org; }",
    "}",
    "",
])

GHOST = NL.join([
    "server_tokens off;",
    "# GHOST OS managed nginx headers v1",
    "more_clear_headers 'Server' 'X-Powered-By' 'X-Padding' 'X-Generator' 'X-AspNet-Version';",
    "proxy_hide_header Server;",
    "proxy_hide_header X-Powered-By;",
    "proxy_hide_header X-Padding;",
    "proxy_intercept_errors on;",
    "error_page 400 401 403 404 405 408 413 414 429 500 501 502 503 504 /_site_unavailable.html;",
    "location = /_site_unavailable.html {",
    "    internal;",
    "    alias /var/www/ghost-web-errors/unavailable.html;",
    "    more_clear_headers 'Server' 'X-Powered-By' 'X-Padding' 'X-Generator' 'X-AspNet-Version';",
    "}",
    "",
])

GHOST_AFTER = NL.join([
    "server_tokens off;",
    "# GHOST OS managed nginx headers v1",
    "proxy_hide_header X-Generator;",
    "proxy_hide_header X-AspNet-Version;",
    "proxy_hide_header Server;",
    "proxy_hide_header X-Powered-By;",
    "proxy_hide_header X-Padding;",
    "proxy_intercept_errors on;",
    "error_page 400 401 403 404 405 408 413 414 429 500 501 502 503 504 /_site_unavailable.html;",
    "location = /_site_unavailable.html {",
    "    internal;",
    "    alias /var/www/ghost-web-errors/unavailable.html;",
    "}",
    "",
])


class HostCase(BashCase):
    def setUp(self):
        super().setUp()
        self.etc = self.base / "etc" / "nginx"
        (self.etc / "modules-enabled").mkdir(parents=True)
        (self.etc / "conf.d").mkdir()
        (self.base / "apt").mkdir()
        put(self.etc / "nginx.conf", NGINX_CONF)
        put(self.etc / "modules-enabled" / "50-mod-stream.conf", "load_module modules/ngx_stream_module.so;" + NL)
        put(self.base / "ver", "1.24.0")

    def run_fn(self, call, **env):
        head = "".join(f'{k}="{v}"; ' for k, v in env.items())
        return self.bash(ENV + head + STUBS + call, self.base)

    def upgrade(self, **env):
        result = self.run_fn('_run_sub _nginx_host_upgrade; echo "RC=$NF_RC"', **env)
        return result, int(values(result.stdout)["RC"])

    def log(self):
        path = self.base / "log"
        return path.read_text(encoding="utf-8").splitlines() if path.exists() else []

    def installs(self):
        return [c for c in self.log() if c.startswith("apt install")]

    def backup(self):
        dirs = list((self.base / "bak").glob("nginx-*"))
        self.assertEqual(len(dirs), 1)
        return dirs[0]

    def version(self):
        return (self.base / "ver").read_text().strip()

    def assert_untouched(self):
        self.assertEqual(self.version(), "1.24.0")
        self.assertEqual(self.installs(), [])
        self.assertTrue((self.etc / "modules-enabled" / "50-mod-stream.conf").exists())
        self.assertFalse((self.base / "apt" / "nginx.list").exists())
        self.assertFalse((self.base / "apt" / "99nginx").exists())
        self.assertFalse((self.base / "keyrings" / "nginx.gpg").exists())


class HostStateTests(HostCase):
    def state(self, **env):
        result = self.run_fn("_nginx_host_state", **env)
        self.assert_ok(result)
        return result.stdout.strip()

    def test_distro_build_below_target_is_vulnerable(self):
        self.assertEqual(self.state(VSUFFIX=" (Ubuntu)"), "vulnerable 1.24.0")

    def test_distro_build_with_backported_fix(self):
        self.assertEqual(self.state(PATCHED="1"), "patched 1.24.0")

    def test_target_and_newer_are_fixed(self):
        put(self.base / "ver", "1.30.7")
        self.assertEqual(self.state(), "fixed 1.30.7")
        put(self.base / "ver", "1.31.9")
        self.assertEqual(self.state(), "fixed 1.31.9")

    def test_foreign_package_or_own_build_is_left_to_the_owner(self):
        self.assertEqual(self.state(PKG="nginx-custom-build"), "custom 1.24.0")
        self.assertEqual(self.state(PKG=""), "custom 1.24.0")

    def test_no_nginx_and_forks_are_not_nginx(self):
        (self.base / "ver").unlink()
        self.assertEqual(self.state(), "none")
        put(self.base / "ver", "1.21.4.3")
        self.assertEqual(self.state(FLAVOR="openresty"), "none")


class HostUpgradeTests(HostCase):
    def test_distro_nginx_goes_to_nginx_org(self):
        result, rc = self.upgrade()
        self.assertEqual(rc, 0, result.stdout + result.stderr)
        self.assertEqual(self.version(), "1.30.7")
        self.assertEqual(self.installs(), ["apt install nginx=1.30.7-1~noble"])
        self.assertIn("http://nginx.org/packages/ubuntu noble nginx", (self.base / "apt" / "nginx.list").read_text())
        self.assertIn("Pin-Priority: 900", (self.base / "apt" / "99nginx").read_text())
        self.assertIn("systemctl restart nginx", self.log())
        # The server's own config stays: the package's nginx.conf has no sites-enabled.
        self.assertEqual((self.etc / "nginx.conf").read_text(), NGINX_CONF)
        self.assertTrue((self.etc / "modules-enabled").is_dir())
        bk = self.backup()
        # Distribution modules go to the backup, the package's own site on port 80 too.
        self.assertEqual(list((self.etc / "modules-enabled").iterdir()), [])
        self.assertTrue((bk / "modules-enabled" / "50-mod-stream.conf").exists())
        self.assertFalse((self.etc / "conf.d" / "default.conf").exists())
        self.assertTrue((bk / "default.conf.nginx-org").exists())
        # The rollback has the package list and the packages themselves.
        self.assertEqual((bk / "packages.txt").read_text().split(),
                         ["nginx=1.24.0-2ubuntu7", "nginx-core=1.24.0-2ubuntu7", "libnginx-mod-stream=1.24.0-2ubuntu7"])
        self.assertEqual(len(list((bk / "debs").glob("*.deb"))), 3)
        self.assertTrue((bk / "etc-nginx.tgz").exists())

    def test_fixed_distribution_build_is_preferred(self):
        result, rc = self.upgrade(DCAND="1.24.0-2ubuntu7.20", DFIXED="1")
        self.assertEqual(rc, 0, result.stdout + result.stderr)
        self.assertIn("distro-check nginx-core=1.24.0-2ubuntu7.20", self.log())
        self.assertEqual(self.installs(), ["apt install --only-upgrade nginx nginx-core libnginx-mod-stream"])
        # Modules, configs and sources stay as they are; nginx.org is not involved.
        self.assertTrue((self.etc / "modules-enabled" / "50-mod-stream.conf").exists())
        self.assertFalse((self.base / "apt" / "nginx.list").exists())
        self.assertNotIn("key", self.log())
        self.assertFalse([c for c in self.log() if c.startswith("pretest")])
        self.assertIn("systemctl restart nginx", self.log())

    def test_ghost_headers_stay_with_the_distribution_build(self):
        put(self.etc / "ghost-site-hardening.conf", GHOST)
        result, rc = self.upgrade(DCAND="1.24.0-2ubuntu7.20", DFIXED="1")
        self.assertEqual(rc, 0, result.stdout + result.stderr)
        self.assertEqual((self.etc / "ghost-site-hardening.conf").read_text(), GHOST)

    def test_distribution_build_without_the_fix_leads_to_nginx_org(self):
        result, rc = self.upgrade(DCAND="1.24.0-2ubuntu7.19")
        self.assertEqual(rc, 0, result.stdout + result.stderr)
        self.assertEqual(self.installs(), ["apt install nginx=1.30.7-1~noble"])

    def test_distribution_build_rolls_back_when_sites_break(self):
        result, rc = self.upgrade(DCAND="1.24.0-2ubuntu7.20", DFIXED="1", WORSE="1")
        self.assertNotEqual(rc, 0)
        self.assertEqual(len([c for c in self.installs() if "--allow-downgrades" in c]), 1)
        self.assertFalse((self.base / "distro").exists())
        self.assertNotIn("Прежние пакеты вернулись не все", result.stderr)

    def test_existing_default_site_is_kept(self):
        put(self.etc / "conf.d" / "default.conf", "server { listen 8080; }" + NL)
        result, rc = self.upgrade()
        self.assertEqual(rc, 0, result.stdout + result.stderr)
        self.assertTrue((self.etc / "conf.d" / "default.conf").exists())

    def test_config_failing_on_new_nginx_changes_nothing(self):
        result, rc = self.upgrade(PRETEST_FAIL="1")
        self.assertNotEqual(rc, 0)
        self.assertIn("geoip2", result.stderr)
        self.assert_untouched()

    def test_ghost_os_headers_move_to_proxy_hide_header(self):
        put(self.etc / "ghost-site-hardening.conf", GHOST)
        result, rc = self.upgrade()
        self.assertEqual(rc, 0, result.stdout + result.stderr)
        self.assertEqual((self.etc / "ghost-site-hardening.conf").read_text(), GHOST_AFTER)
        self.assertEqual(self.version(), "1.30.7")
        self.assertEqual(next((self.backup() / "ghost").iterdir()).read_text(), GHOST)

    def test_ghost_os_rewrite_declined_changes_nothing(self):
        put(self.etc / "ghost-site-hardening.conf", GHOST)
        result = self.run_fn(
            'confirm() { case "$1" in Переписать*) return 1 ;; esac; }; _run_sub _nginx_host_upgrade; echo "RC=$NF_RC"')
        rc = int(values(result.stdout)["RC"])
        self.assertNotEqual(rc, 0)
        self.assertEqual((self.etc / "ghost-site-hardening.conf").read_text(), GHOST)
        self.assert_untouched()

    def test_headers_more_outside_ghost_os_is_not_rewritten(self):
        own = "more_set_headers 'Server: Apache';" + NL
        put(self.etc / "own.conf", own)
        result, rc = self.upgrade()
        self.assertNotEqual(rc, 0)
        self.assertIn("own.conf", result.stderr)
        self.assertEqual((self.etc / "own.conf").read_text(), own)
        self.assert_untouched()

    def test_removing_other_packages_is_refused(self):
        result, rc = self.upgrade(EXTRA_REMV="python3-certbot-nginx")
        self.assertNotEqual(rc, 0)
        self.assertIn("python3-certbot-nginx", result.stderr)
        self.assert_untouched()

    def test_stable_below_target_is_refused(self):
        result, rc = self.upgrade(CAND="1.30.6-1~noble")
        self.assertNotEqual(rc, 0)
        self.assert_untouched()

    def test_candidate_not_from_nginx_org_is_refused(self):
        result, rc = self.upgrade(CAND="1.24.0-2ubuntu7.1")
        self.assertNotEqual(rc, 0)
        self.assert_untouched()

    def test_repo_or_key_failure_changes_nothing(self):
        for flag in ("REPO_FAIL", "KEY_FAIL"):
            with self.subTest(flag):
                result, rc = self.upgrade(**{flag: "1"})
                self.assertNotEqual(rc, 0)
                self.assert_untouched()

    def test_sites_answering_worse_roll_back(self):
        result, rc = self.upgrade(WORSE="1")
        self.assertNotEqual(rc, 0)
        self.assertIn("a.example.org: 200 → 502", result.stderr)
        self.assertEqual(self.version(), "1.24.0")
        rollback = [c for c in self.installs() if "--allow-downgrades" in c]
        self.assertEqual(len(rollback), 1)
        self.assertEqual(rollback[0].count(".deb"), 3)
        self.assertTrue((self.etc / "modules-enabled" / "50-mod-stream.conf").exists())
        self.assertFalse((self.etc / "conf.d" / "default.conf").exists())
        self.assertEqual((self.etc / "nginx.conf").read_text(), NGINX_CONF)
        self.assertFalse((self.base / "apt" / "nginx.list").exists())

    def test_own_mime_types_survive_the_package(self):
        put(self.etc / "mime.types", "types { text/plain txt; }" + NL)
        result, rc = self.upgrade()
        self.assertEqual(rc, 0, result.stdout + result.stderr)
        self.assertEqual((self.etc / "mime.types").read_text(), "types { text/plain txt; }" + NL)

    def test_rollback_goes_to_the_end_even_if_a_step_fails(self):
        result, rc = self.upgrade(WORSE="1", TAR_FAIL="1")
        self.assertNotEqual(rc, 0)
        self.assertIn("не распаковались", result.stderr)
        self.assertEqual(self.log().count("systemctl restart nginx"), 2)
        self.assertEqual(self.version(), "1.24.0")

    def test_ghost_files_come_back_on_rollback(self):
        put(self.etc / "ghost-site-hardening.conf", GHOST)
        result, rc = self.upgrade(DEAD="1")
        self.assertNotEqual(rc, 0)
        self.assertEqual((self.etc / "ghost-site-hardening.conf").read_text(), GHOST)
        self.assertEqual(self.version(), "1.24.0")

    def test_failed_install_rolls_back(self):
        result, rc = self.upgrade(INSTALL_FAIL="1")
        self.assertNotEqual(rc, 0)
        self.assertTrue((self.etc / "modules-enabled" / "50-mod-stream.conf").exists())
        self.assertFalse((self.base / "apt" / "nginx.list").exists())

    def test_server_already_on_nginx_org_keeps_its_source(self):
        put(self.base / "ver", "1.30.6")
        own = "deb [signed-by=/usr/share/keyrings/nginx-archive-keyring.gpg] http://nginx.org/packages/ubuntu noble nginx" + NL
        put(self.base / "apt" / "nginx.list", own)
        result, rc = self.upgrade()
        self.assertEqual(rc, 0, result.stdout + result.stderr)
        self.assertNotIn("key", self.log())
        self.assertNotIn("apt-update", self.log())
        self.assertEqual((self.base / "apt" / "nginx.list").read_text(), own)
        self.assertEqual(self.version(), "1.30.7")
        # The same server when something breaks: its source stays as it was.
        put(self.base / "ver", "1.30.6")
        result, rc = self.upgrade(DEAD="1")
        self.assertNotEqual(rc, 0)
        self.assertEqual((self.base / "apt" / "nginx.list").read_text(), own)

    def test_held_package_is_released_on_consent(self):
        result, rc = self.upgrade(HELD="nginx nginx-core")
        self.assertEqual(rc, 0, result.stdout + result.stderr)
        self.assertIn("apt-mark unhold nginx nginx-core", self.log())

    def test_cancel_changes_nothing(self):
        result, rc = self.upgrade(NO="1")
        self.assertEqual(rc, 0)
        self.assert_untouched()

    def test_fixed_host_is_left_alone(self):
        put(self.base / "ver", "1.30.7")
        result, rc = self.upgrade()
        self.assertEqual(rc, 0)
        self.assertEqual(self.log(), [])


class ProbeTests(HostCase):
    def test_site_names_from_config(self):
        put(self.etc / "conf.d" / "more.conf", NL.join([
            "server {",
            "    server_name c.example.org",
            "                *.example.org ~^re$ localhost;",
            "    # server_name commented.example.org;",
            "}", ""]))
        result = self.run_fn("_nginx_host_names")
        self.assert_ok(result)
        self.assertEqual(result.stdout.split(), ["a.example.org", "b.example.org", "c.example.org"])

    def test_only_sites_that_got_worse(self):
        before = "x.a.example.org=200 a.example.org=200 b.example.org=404 c.example.org=000 d.example.org=503 "
        after = "x.a.example.org=200 a.example.org=502 b.example.org=404 c.example.org=000 d.example.org=000 "
        result = self.run_fn(f'_nginx_probe_worse "{before}" "{after}"')
        self.assert_ok(result)
        self.assertEqual(result.stdout.splitlines(), ["a.example.org: 200 → 502"])

    def test_site_missing_after_counts_as_worse(self):
        result = self.run_fn('_nginx_probe_worse "a.example.org=301 " ""')
        self.assertEqual(result.stdout.splitlines(), ["a.example.org: 301 → нет ответа"])


SCTP_STUBS = r'''
_sctp_builtin() { [ -n "${BUILTIN:-}" ]; }
_sctp_users() { if [ -n "${USERS:-}" ]; then echo "$USERS"; fi; }
rmmod() { echo "rmmod $1" >> "$LOG"; if [ -z "${BUSY:-}" ]; then rm -rf "${SCTP_SYS:?}/$1"; else return 1; fi; }
'''


class SctpTests(HostCase):
    def sctp(self, loaded=False, **env):
        if loaded:
            (self.base / "sys" / "sctp").mkdir(parents=True)
            (self.base / "sys" / "sctp_diag").mkdir()
        result = self.run_fn(SCTP_STUBS + '_run_sub _sctp_off; echo "RC=$NF_RC"; echo "STATE=$(_sctp_state)"', **env)
        v = values(result.stdout)
        return result, int(v["RC"]), v["STATE"]

    def conf(self):
        return self.base / "modprobe.d" / "disable-sctp.conf"

    def test_open_server_gets_the_ban(self):
        result, rc, state = self.sctp()
        self.assertEqual((rc, state), (0, "off"))
        text = self.conf().read_text()
        self.assertIn("install sctp /bin/false" + NL, text)
        self.assertIn("install sctp_diag /bin/false" + NL, text)

    def test_loaded_module_is_unloaded(self):
        result, rc, state = self.sctp(loaded=True)
        self.assertEqual((rc, state), (0, "off"))
        self.assertEqual(self.log(), ["rmmod sctp_diag", "rmmod sctp"])

    def test_busy_module_waits_for_reboot(self):
        result, rc, state = self.sctp(loaded=True, BUSY="1")
        self.assertEqual((rc, state), (0, "pending"))
        self.assertIn("перезагрузки", result.stderr)

    def test_server_using_sctp_is_not_touched(self):
        result, rc, state = self.sctp(USERS="контейнер sigtran")
        self.assertNotEqual(rc, 0)
        self.assertEqual(state, "open")
        self.assertFalse(self.conf().exists())

    def test_builtin_sctp_is_reported_not_banned(self):
        result, rc, state = self.sctp(BUILTIN="1")
        self.assertEqual((rc, state), (0, "builtin"))
        self.assertFalse(self.conf().exists())

    def test_ban_written_by_hand_is_recognised(self):
        (self.base / "modprobe.d").mkdir()
        put(self.base / "modprobe.d" / "no-sctp.conf", "install  sctp /bin/true" + NL)
        result, rc, state = self.sctp()
        self.assertEqual((rc, state), (0, "off"))
        self.assertFalse(self.conf().exists())


MENU_STUBS = r'''
_nginx_host_state() { echo "${HOST:-none}"; }
require_node() { [ -n "${NODE:-}" ]; }
_nginx_host_upgrade() { echo host >> "$LOG"; false; echo "host after error" >> "$LOG"; }
_nginx_docker_upgrade() { echo docker >> "$LOG"; }
_sctp_off() { echo sctp >> "$LOG"; }
'''


class MenuTests(HostCase):
    def menu(self, **env):
        result = self.run_fn(MENU_STUBS + 'run_block "nginx" block_nginx_upgrade; echo "RC=$?"', **env)
        return int(values(result.stdout)["RC"]), self.log()

    def test_every_part_runs_and_a_failure_stops_only_its_own_part(self):
        rc, log = self.menu(HOST="vulnerable 1.24.0", NODE="1")
        self.assertNotEqual(rc, 0)
        self.assertEqual(log, ["host", "docker", "sctp"])

    def test_server_without_nginx_still_gets_sctp(self):
        rc, log = self.menu()
        self.assertEqual((rc, log), (0, ["sctp"]))


AUDIT_STUBS = r'''
AUD_WARN=0 AUD_FAIL=0; AUD_FIX_DESC=() AUD_FIX_COST=() AUD_FIX_FN=() AUD_FIX_ARG=() AUD_FIX_STATE=()
_nginx_host_state() { echo "${HOST:-none}"; }
_nginx_running_version() { echo "${CONTAINER:-}"; }
_sctp_state() { echo "${SCTP:-off}"; }
_sctp_users() { :; }
'''


class AuditTests(HostCase):
    def audit(self, **env):
        result = self.run_fn(AUDIT_STUBS + '_audit_nginx_cve; echo "FIX=${AUD_FIX_FN[*]}"; echo "FAIL=$AUD_FAIL"', **env)
        self.assert_ok(result)
        v = values(result.stdout)
        return v["FIX"].split(), int(v["FAIL"])

    def test_everything_open(self):
        fixes, fails = self.audit(HOST="vulnerable 1.24.0", CONTAINER="1.30.1", SCTP="open")
        self.assertEqual(fixes, ["_nginx_host_upgrade", "_nginx_docker_upgrade", "_sctp_off"])
        self.assertEqual(fails, 2)

    def test_everything_closed(self):
        self.assertEqual(self.audit(HOST="fixed 1.30.7", CONTAINER="1.30.7"), ([], 0))
        self.assertEqual(self.audit(HOST="patched 1.24.0"), ([], 0))

    def test_module_in_memory_asks_for_reboot_but_not_during_install(self):
        self.assertEqual(self.audit(SCTP="pending")[0], ["_fix_reboot"])
        self.assertEqual(self.audit(SCTP="pending", AUD_REBOOT_LATER="1")[0], [])


class GhostRewriteTests(HostCase):
    def test_rewrite_matches_what_was_done_by_hand(self):
        f = self.etc / "ghost-site-hardening.conf"
        put(f, GHOST)
        result = self.run_fn('_nginx_ghost_rewrite "$NGINX_ETC/ghost-site-hardening.conf"')
        self.assert_ok(result)
        self.assertEqual(f.read_text(), GHOST_AFTER)

    def test_wildcards_or_set_headers_are_not_ghost_rewritable(self):
        for line in ("more_clear_headers 'X-Hidden-*';", "more_clear_headers -s 404 'X-A';", "more_set_headers 'Server: x';"):
            with self.subTest(line):
                put(self.etc / "g.conf", "# GHOST OS managed nginx headers v1" + NL + line + NL)
                result = self.run_fn('_nginx_ghost_file "$NGINX_ETC/g.conf" && echo YES || echo NO')
                self.assertEqual(result.stdout.strip(), "NO")


if __name__ == "__main__":
    unittest.main()
