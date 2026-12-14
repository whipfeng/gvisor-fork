#!/usr/bin/env python3
"""敏感信息扫描器（pre-commit / 全量审计共用）。

设计要点：
- 仓库是公开仓库，环境相关的真实地址、端口、用户名、路径、MAC、令牌均属敏感信息。
- 特征值只以 SHA-256 形式存放在 .githooks/sensitive-hashes.txt，明文不入库。
  * ip4:<sha>            完整 IPv4
  * p24:<sha>            /24 前缀（a.b.c）
  * p16:<sha>            /16 前缀（a.b）
  * str:<len>:<sha>      任意固定长度字符串（用户名、路径、端口、MAC、IPv6 等）
- 默认不回显命中的明文，避免日志二次泄漏。

用法：
  python3 scripts/sensitive-scan.py --staged        # pre-commit：扫描暂存区新增行
  python3 scripts/sensitive-scan.py --tree          # 扫描当前 HEAD 全量文件
  python3 scripts/sensitive-scan.py --commit <rev>  # 扫描某个提交新增/修改的文件
  python3 scripts/sensitive-scan.py --history       # 扫描全部历史新增行（慢）
  python3 scripts/sensitive-scan.py --messages      # 扫描全部提交信息（含 tag）
  python3 scripts/sensitive-scan.py --add-ip 1.2.3.4
  python3 scripts/sensitive-scan.py --add-prefix24 1.2.3
  python3 scripts/sensitive-scan.py --add-prefix16 1.2
  python3 scripts/sensitive-scan.py --add-literal "user@"
"""

import argparse
import hashlib
import os
import re
import subprocess
import sys

HASH_REL = os.path.join(".githooks", "sensitive-hashes.txt")
HEADER = "# format: ip4:<sha256> | p24:<sha256> | p16:<sha256> | str:<len>:<sha256>\n"

IPV4_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
TOKEN_RE = re.compile(r"[^\s'\"`;,()\[\]{}<>|]+")

PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----"
)
PEER_TOKEN_RE = re.compile(r"\bphk_[A-Za-z0-9]{8,}\b")
SECRET_ASSIGN_RE = re.compile(
    r"""(?ix)
    (?<![A-Za-z0-9_])
    (?:password|passwd|secret|token|api[_-]?key)
    \b
    \s*(?::|=)\s*
    (?:
        "([^"\n]{8,})"
      | '([^'\n]{8,})'
      | ([A-Za-z0-9_!@#%^&*+\-]{8,})
    )
    """
)
PLACEHOLDER_WORDS = (
    "example", "placeholder", "redacted", "change", "changeme", "your",
    "xxx", "test", "mock", "dummy", "fake", "sample", "todo", "fixme",
)
CODE_CHARS = re.compile(r"[()\[\].?$+{}<>]")

# CA/trust material must never be tracked, even when content scanning cannot see
# it (binary PKCS#12, DER, or a public cert that is not itself a secret).
FORBIDDEN_PATH_RE = re.compile(
    r"""(?ix)
    (^|/)
    (?:
        ca\.(?:key|crt) |
        node\.(?:key|crt) |
        client-all\.(?:crt|p12) |
        client\.(?:crt|p12) |
        admin\.pub |
        roster\.json | policy\.json | registry\.json | ops\.json |
        \.env
    )$
    | \.(?:p12|pfx|jks|pem|crt|key|csr|srl)$
    """
)
FORBIDDEN_DIR_RE = re.compile(r"(?i)^(?:dist|archive|data)/")


def forbidden_path(path):
    p = path.replace("\\", "/")
    if FORBIDDEN_DIR_RE.match(p):
        return "敏感目录"
    if FORBIDDEN_PATH_RE.search(p):
        return "敏感路径"
    return None


def scan_paths(paths, findings, kind):
    for path in paths:
        label = forbidden_path(path)
        if label:
            findings.append((kind, path, 0, [label]))


def cred_labels(line):
    """识别真实凭据；占位符、代码表达式、标识符一律不报，避免 pre-commit 噪音。"""
    labels = []
    low = line.lower()
    if PRIVATE_KEY_RE.search(line) and "placeholder" not in low and "示例" not in line:
        labels.append("私钥块")
    if PEER_TOKEN_RE.search(line):
        labels.append("peer token")
    for m in SECRET_ASSIGN_RE.finditer(line):
        value = m.group(1) or m.group(2) or m.group(3)
        quoted = bool(m.group(1) or m.group(2))
        if CODE_CHARS.search(value):
            continue
        lowered = value.lower()
        if any(w in lowered for w in PLACEHOLDER_WORDS):
            continue
        if quoted:
            if len(value) < 16 and not re.search(r"\d", value):
                continue
        else:
            # 裸值只认「同时含数字和符号」的高熵串（如 env-admin-2026），
            # 避免把 DB-managed、sha224Hex 之类普通文本/标识符当口令
            if not (re.search(r"\d", value) and re.search(r"[!@#%^&*+\-]", value)):
                continue
        labels.append("疑似口令")
        break
    return labels


def sha(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def repo_root():
    try:
        out = subprocess.check_output(["git", "rev-parse", "--show-toplevel"], text=True)
        return out.strip()
    except subprocess.CalledProcessError:
        return os.getcwd()


class Hashes:
    def __init__(self, path):
        self.path = path
        self.ip4 = set()
        self.p24 = set()
        self.p16 = set()
        self.strs = {}  # length -> set(sha)
        self.load()

    def load(self):
        if not os.path.exists(self.path):
            return
        with open(self.path, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                parts = line.split(":")
                if parts[0] == "ip4" and len(parts) == 2:
                    self.ip4.add(parts[1])
                elif parts[0] == "p24" and len(parts) == 2:
                    self.p24.add(parts[1])
                elif parts[0] == "p16" and len(parts) == 2:
                    self.p16.add(parts[1])
                elif parts[0] == "str" and len(parts) == 3:
                    self.strs.setdefault(int(parts[1]), set()).add(parts[2])

    def add_ip4(self, ip):
        self.ip4.add(sha(ip))

    def add_p24(self, prefix):
        self.p24.add(sha(prefix))

    def add_p16(self, prefix):
        self.p16.add(sha(prefix))

    def add_str(self, value):
        self.strs.setdefault(len(value), set()).add(sha(value))

    def save(self):
        lines = [HEADER.rstrip("\n")]
        for h in sorted(self.ip4):
            lines.append("ip4:" + h)
        for h in sorted(self.p24):
            lines.append("p24:" + h)
        for h in sorted(self.p16):
            lines.append("p16:" + h)
        for length in sorted(self.strs):
            for h in sorted(self.strs[length]):
                lines.append("str:%d:%s" % (length, h))
        with open(self.path, "w", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")


_SHORT_NEEDLE_MAX = 7


def _short_needle_boundary_ok(token, i, length):
    """短特征串（端口/用户名/短域名）必须处于词边界。

    否则会误伤 go.sum/go.mod 摘要、十六进制哈希、长数字时间戳：
    例如 SSH 端口号会命中依赖版本号中的长数字串。
    仅用 ASCII 判断边界，保证特征串紧邻中文时仍可命中。
    """
    if length > _SHORT_NEEDLE_MAX:
        return True
    if i > 0:
        left = token[i - 1]
        if left.isascii() and left.isalnum():
            return False
    end = i + length
    if end < len(token):
        right = token[end]
        if right.isascii() and right.isalnum():
            return False
    return True


def check_line(line, hashes):
    labels = cred_labels(line)
    for m in IPV4_RE.finditer(line):
        ip = m.group(0)
        if sha(ip) in hashes.ip4:
            labels.append("环境 IP")
            continue
        parts = ip.split(".")
        if sha(".".join(parts[:3])) in hashes.p24:
            labels.append("环境网段")
            continue
        if sha(".".join(parts[:2])) in hashes.p16:
            labels.append("环境网段")
    # 按 token 切分后再做定长子串哈希，避免 minified JS 等超长行拖慢全历史审计
    for token in TOKEN_RE.findall(line):
        for length, shas in hashes.strs.items():
            if length > len(token):
                continue
            for i in range(len(token) - length + 1):
                if not _short_needle_boundary_ok(token, i, length):
                    continue
                if sha(token[i : i + length]) in shas:
                    labels.append("环境特征串")
                    return sorted(set(labels))
    return sorted(set(labels))


def is_binary_data(data):
    return b"\0" in data[:8192]


def scan_added_lines(iterable, hashes, findings, source_kind="staged"):
    for source, lineno, line in iterable:
        labels = check_line(line, hashes)
        if labels:
            findings.append((source_kind, source, lineno, sorted(set(labels))))


def staged_iter():
    files = subprocess.check_output(
        ["git", "diff", "--cached", "--name-only", "--diff-filter=ACMR"], text=True
    ).splitlines()
    for path in files:
        stat = subprocess.check_output(["git", "diff", "--cached", "--numstat", "--", path], text=True)
        if stat.strip().startswith("-\t"):
            continue
        yield ("<path>", 0, path)
        diff = subprocess.check_output(
            ["git", "diff", "--cached", "-U0", "--", path], text=True, errors="replace"
        )
        for line in diff.splitlines():
            if line.startswith("+") and not line.startswith("+++"):
                yield (path, 0, line[1:])


def tree_iter():
    files = subprocess.check_output(["git", "ls-files"], text=True).splitlines()
    for path in files:
        if not os.path.isfile(path):
            continue
        try:
            if os.path.getsize(path) > 4 * 1024 * 1024:
                continue
            with open(path, "rb") as f:
                data = f.read()
        except OSError:
            continue
        if is_binary_data(data):
            continue
        yield ("<path>", 0, path)
        for i, line in enumerate(data.decode("utf-8", errors="replace").splitlines(), 1):
            yield (path, i, line)


def commit_paths(rev):
    """Files added/modified by rev; merge commits fall back to the full tree."""
    out = subprocess.check_output(
        ["git", "diff-tree", "--root", "--no-commit-id", "-r", "--name-only",
         "--diff-filter=ACMR", "-z", rev]
    )
    paths = [p.decode("utf-8", "replace") for p in out.split(b"\0") if p]
    if not paths:
        out = subprocess.check_output(["git", "ls-tree", "-r", "--name-only", "-z", rev])
        paths = [p.decode("utf-8", "replace") for p in out.split(b"\0") if p]
    return paths


def commit_iter(rev, paths):
    """Read each path's blob at rev and yield its text lines (skip binary/large)."""
    for path in paths:
        try:
            data = subprocess.check_output(
                ["git", "cat-file", "blob", "%s:%s" % (rev, path)],
                stderr=subprocess.DEVNULL,
            )
        except subprocess.CalledProcessError:
            continue
        if len(data) > 4 * 1024 * 1024 or is_binary_data(data):
            continue
        for i, line in enumerate(data.decode("utf-8", errors="replace").splitlines(), 1):
            yield (path, i, line)


def history_iter():
    proc = subprocess.Popen(
        ["git", "log", "-p", "--all", "--no-color", "--format=commit %H"],
        stdout=subprocess.PIPE,
        text=True,
        errors="replace",
    )
    commit = "?"
    for line in proc.stdout:
        if line.startswith("commit "):
            commit = line.strip().split(" ", 1)[1]
            continue
        if line.startswith("+") and not line.startswith("+++"):
            yield (commit, 0, line[1:])
    proc.wait()


def messages_iter():
    proc = subprocess.Popen(
        ["git", "log", "--all", "--no-color", "--format=commit %H%n%B"],
        stdout=subprocess.PIPE,
        text=True,
        errors="replace",
    )
    source = "?"
    for line in proc.stdout:
        if line.startswith("commit "):
            source = line.strip().split(" ", 1)[1]
            continue
        yield (source, 0, line.rstrip("\n"))
    proc.wait()
    # 轻量 tag 没有 tagger，annotated tag 的说明也纳入扫描
    for tag in subprocess.check_output(["git", "tag", "-l"], text=True).splitlines():
        body = subprocess.check_output(
            ["git", "tag", "-l", "--format=%(contents)", tag], text=True, errors="replace"
        )
        for line in body.splitlines():
            if line.strip():
                yield ("tag:" + tag, 0, line)


def print_findings(findings):
    if not findings:
        print("✓ 敏感信息扫描通过")
        return True
    print("✗ 敏感信息扫描命中 %d 处（明文已隐去）:" % len(findings))
    for kind, source, lineno, labels in findings[:50]:
        loc = source if lineno == 0 else "%s:%d" % (source, lineno)
        print("  [%s] %s -> %s" % (kind, loc, "/".join(labels)))
    if len(findings) > 50:
        print("  ... 另有 %d 处未显示" % (len(findings) - 50))
    return False


def force_utf8_stdio():
    """Windows 中文控制台默认 GBK，输出 ✓/✗ 会 UnicodeEncodeError。"""
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass


def main():
    force_utf8_stdio()
    ap = argparse.ArgumentParser()
    ap.add_argument("--staged", action="store_true")
    ap.add_argument("--tree", action="store_true")
    ap.add_argument("--commit", metavar="REV",
                    help="scan files added/modified by REV")
    ap.add_argument("--history", action="store_true")
    ap.add_argument("--messages", action="store_true")
    ap.add_argument("--stdin-lines", action="store_true",
                    help="scan lines from stdin (e.g. git log --format=%%B for a commit range)")
    ap.add_argument("--add-ip")
    ap.add_argument("--add-prefix24")
    ap.add_argument("--add-prefix16")
    ap.add_argument("--add-literal")
    args = ap.parse_args()

    root = repo_root()
    hash_path = os.path.join(root, HASH_REL)
    hashes = Hashes(hash_path)

    changed = False
    if args.add_ip:
        hashes.add_ip4(args.add_ip)
        changed = True
    if args.add_prefix24:
        hashes.add_p24(args.add_prefix24)
        changed = True
    if args.add_prefix16:
        hashes.add_p16(args.add_prefix16)
        changed = True
    if args.add_literal:
        hashes.add_str(args.add_literal)
        changed = True
    if changed:
        os.makedirs(os.path.dirname(hash_path), exist_ok=True)
        hashes.save()
        print("✓ 已写入特征哈希: %s" % os.path.relpath(hash_path, root))
        return 0

    findings = []
    if args.staged:
        staged_paths = subprocess.check_output(
            ["git", "diff", "--cached", "--name-only", "--diff-filter=ACMR"], text=True
        ).splitlines()
        scan_paths(staged_paths, findings, "staged")
        scan_added_lines(staged_iter(), hashes, findings, "staged")
    elif args.tree:
        tree_paths = subprocess.check_output(["git", "ls-files"], text=True).splitlines()
        scan_paths(tree_paths, findings, "tree")
        scan_added_lines(tree_iter(), hashes, findings, "tree")
    elif args.commit:
        paths = commit_paths(args.commit)
        scan_paths(paths, findings, "commit")
        scan_added_lines(commit_iter(args.commit, paths), hashes, findings, "commit")
    elif args.history:
        # 历史模式只扫内容：已知的旧泄露对象需要人工清理，不能让它永久卡住 CI。
        scan_added_lines(history_iter(), hashes, findings, "history")
    elif args.messages:
        scan_added_lines(messages_iter(), hashes, findings, "messages")
    elif args.stdin_lines:
        scan_added_lines(
            (("<stdin>", 0, line.rstrip("\n")) for line in sys.stdin),
            hashes,
            findings,
            "messages",
        )
    else:
        ap.print_help()
        return 2
    return 0 if print_findings(findings) else 1


if __name__ == "__main__":
    sys.exit(main())
