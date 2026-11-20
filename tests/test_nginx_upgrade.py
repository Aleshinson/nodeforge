"""nginx of the node stack (container remnawave-nginx) up to NGINX_TARGET. Only nginx is pulled and recreated; the node image is never touched."""
import unittest

from test_install import BashCase, NL, put


def compose(tag):
    return NL.join([
        "services:",
        "  remnawave-nginx:",
        "    image: nginx:" + tag,
        "    container_name: remnawave-nginx",
        "  remnanode:",
        "    image: remnawave/node:latest",
        "",
    ])


# docker is stubbed: every call goes to $LOG; the running version lives in a file and follows the compose file after `up`.
STUBS = '''
require_node() { NODE_DIR="$DIR"; }
ask() { printf -v "$1" '%s' "$3"; }
confirm() { return 0; }
sleep() { :; }
docker() {
  echo "docker $*" >> "$LOG"
  case "$1 $2" in
    "exec remnawave-nginx") v="$(cat "$DIR/runver" 2>/dev/null)"; [ -n "$v" ] && echo "nginx version: nginx/$v" >&2; return 0 ;;
    "pull -q") [ -z "${PULL_FAIL:-}" ] ;;
    "run --rm") [ -z "${CONF_FAIL:-}" ] ;;
    "inspect -f")
      case "$3" in
        *Mounts*) echo "-v /opt/remnanode/nginx.conf:/etc/nginx/conf.d/default.conf:ro " ;;
        *service*) echo "remnawave-nginx" ;;
      esac ;;
    "compose up")
      [ -n "${UP_FAIL:-}" ] || grep -oE 'nginx:[0-9.]+' "$NODE_DIR/docker-compose.yml" | head -n1 | cut -d: -f2 > "$DIR/runver" ;;
  esac
}
'''


class NginxUpgradeTests(BashCase):
    def setUp(self):
        super().setUp()
        self.dir = self.base / "node"
        self.dir.mkdir()
        self.file = self.dir / "docker-compose.yml"
        self.log = self.base / "docker.log"

    def run_block(self, tag, running, **flags):
        put(self.file, compose(tag))
        put(self.dir / "runver", running)
        # Absolute paths: the block does `cd "$NODE_DIR"` before calling docker.
        script = ('DIR="$(cd "$1" && pwd)"; LOG="$PWD/$2"; NGINX_TARGET=1.30.7; '
                  + "".join(f"{k}=1; " for k in flags) + STUBS + "_nginx_docker_upgrade")
        return self.bash(script, self.dir, self.log)

    def calls(self):
        return self.log.read_text().splitlines() if self.log.exists() else []

    def compose_calls(self):
        return [c for c in self.calls() if c.startswith("docker compose")]

    def test_old_version_recreates_only_nginx(self):
        result = self.run_block("1.30.1", "1.30.1")
        self.assert_ok(result)
        text = self.file.read_text()
        self.assertIn("image: nginx:1.30.7", text)
        self.assertIn("image: remnawave/node:latest", text)
        self.assertEqual(self.compose_calls(), ["docker compose up -d --no-deps remnawave-nginx"])
        self.assertIn("image: nginx:1.30.1", (self.dir / "docker-compose.yml.bak").read_text())

    def test_floating_tag_with_old_build_is_pinned(self):
        result = self.run_block("1.30", "1.30.6")
        self.assert_ok(result)
        self.assertIn("image: nginx:1.30.7" + NL, self.file.read_text())
        self.assertEqual(self.compose_calls(), ["docker compose up -d --no-deps remnawave-nginx"])

    def test_current_version_is_left_alone(self):
        result = self.run_block("1.30.7", "1.30.7")
        self.assert_ok(result)
        self.assertEqual(self.file.read_text(), compose("1.30.7"))
        self.assertEqual(self.compose_calls(), [])

    def test_newer_version_is_left_alone(self):
        result = self.run_block("1.31.9", "1.31.9")
        self.assert_ok(result)
        self.assertEqual(self.compose_calls(), [])

    def test_config_failing_on_new_image_changes_nothing(self):
        result = self.run_block("1.30.1", "1.30.1", CONF_FAIL=1)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.file.read_text(), compose("1.30.1"))
        self.assertEqual(self.compose_calls(), [])

    def test_missing_tag_changes_nothing(self):
        result = self.run_block("1.30.1", "1.30.1", PULL_FAIL=1)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.file.read_text(), compose("1.30.1"))
        self.assertEqual(self.compose_calls(), [])

    def test_nginx_not_coming_up_rolls_back(self):
        result = self.run_block("1.30.1", "1.30.1", UP_FAIL=1)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.file.read_text(), compose("1.30.1"))
        self.assertEqual(self.compose_calls(), ["docker compose up -d --no-deps remnawave-nginx"] * 2)

    def test_never_pulls_the_whole_stack(self):
        self.run_block("1.30.1", "1.30.1")
        self.assertFalse([c for c in self.calls() if c.startswith("docker compose pull")])


if __name__ == "__main__":
    unittest.main()
