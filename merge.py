import ipaddress
import json
from pathlib import Path
import re
import time
from typing import Optional, Tuple

import requests

BASE_DIR = Path(__file__).resolve().parent
SOURCE_FILE = BASE_DIR / "source.json"
WHITELIST_FILE = BASE_DIR / "whitelist"
OUTPUT_FILE = BASE_DIR / "hosts"
TARGET_IP = "0.0.0.0"
KEEP_DOMAIN_COMMENTS = False
REQUEST_TIMEOUT = 30

VALID_DOMAIN_REGEX = re.compile(
    r"(?:[a-z0-9_]|[a-z0-9_][a-z0-9_-]*[a-z0-9_])"
    r"(?:\.(?:[a-z0-9_]|[a-z0-9_][a-z0-9_-]*[a-z0-9_]))+"
)
STATIC_IP_REGEX = re.compile(r"^(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})$")


def domain_to_idna(line: str) -> str:
    if line.startswith("#"):
        return line

    tab_pos = line.find("\t")
    space_pos = line.find(" ")

    if tab_pos > -1 and space_pos > -1:
        separator = " " if space_pos < tab_pos else "\t"
    elif tab_pos != -1:
        separator = "\t"
    elif space_pos != -1:
        separator = " "
    else:
        separator = ""

    if not separator:
        try:
            return line.encode("IDNA").decode("UTF-8")
        except UnicodeError:
            return line

    parts = line.split(separator)
    try:
        idx = 1
        while idx < len(parts) and not parts[idx]:
            idx += 1

        if idx < len(parts):
            token = parts[idx]
            comment = ""
            if "#" in token:
                c_idx = token.find("#")
                comment = token[c_idx:]
                token = token[:c_idx]
            parts[idx] = token.encode("IDNA").decode("UTF-8") + comment
    except (IndexError, UnicodeError):
        pass

    return separator.join(parts)


def fetch_source(url: str) -> Optional[str]:
    try:
        resp = requests.get(url, timeout=REQUEST_TIMEOUT)
        resp.raise_for_status()
    except requests.RequestException as err:
        print(f"[錯誤] 無法抓取 {url}: {err}")
        return None

    resp.encoding = resp.apparent_encoding or "UTF-8"
    text = resp.text.replace("\r", "")
    return "\n".join(domain_to_idna(line) for line in text.split("\n"))


def is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def normalize_rule(
    rule: str, target_ip: str, keep_comments: bool
) -> Tuple[Optional[str], Optional[str]]:
    split_rule = rule.split(maxsplit=1)
    if not split_rule:
        return None, None

    if is_ip(split_rule[0]):
        if len(split_rule) < 2:
            return None, None
        rest = split_rule[1].split(maxsplit=1)
        hostname = rest[0].lower()
        suffix = rest[1] if len(rest) > 1 else None
    elif not STATIC_IP_REGEX.search(split_rule[0]):
        hostname = split_rule[0].lower()
        suffix = split_rule[1] if len(split_rule) > 1 else None
    else:
        return None, None

    if (
        is_ip(hostname)
        or STATIC_IP_REGEX.search(hostname)
        or not VALID_DOMAIN_REGEX.fullmatch(hostname)
    ):
        return None, None

    formatted = f"{target_ip} {hostname}"
    if keep_comments and suffix:
        clean_suffix = suffix.strip()
        if clean_suffix.startswith("#"):
            formatted += f" {clean_suffix}"
        else:
            formatted += f" # {clean_suffix}"

    return hostname, formatted


def load_whitelist(path: Path) -> set[str]:
    if not path.is_file():
        return set()

    items = set()
    for raw in path.read_text(encoding="UTF-8").splitlines():
        line = raw.strip().lower()
        if line and not line.startswith("#"):
            items.add(line)
    return items


def is_whitelisted(hostname: str, whitelist: set[str]) -> bool:
    return any(hostname == w or hostname.endswith("." + w) for w in whitelist)


def main() -> None:
    if not SOURCE_FILE.is_file():
        raise FileNotFoundError(f"找不到來源設定檔: {SOURCE_FILE}")

    sources = json.loads(SOURCE_FILE.read_text(encoding="UTF-8"))
    whitelist = load_whitelist(WHITELIST_FILE)

    seen_domains = {
        "localhost",
        "localhost.localdomain",
        "local",
        "broadcasthost",
    }
    valid_rules = []
    active_sources = []

    for item in sources:
        if item.get("pause", False):
            continue

        name = item.get("name", item["url"])
        url = item["url"]
        print(f"正在更新: {name} ({url})")

        content = fetch_source(url)
        if not content:
            continue

        active_sources.append((name, url))

        for raw_line in content.splitlines():
            line = re.sub(r"\s+", " ", raw_line.strip()).rstrip(" .")
            if not line or line.startswith("#") or "::1" in line or "@" in line:
                continue

            hostname, normalized = normalize_rule(
                line, target_ip=TARGET_IP, keep_comments=KEEP_DOMAIN_COMMENTS
            )
            if not hostname or not normalized:
                continue
            if hostname in seen_domains or is_whitelisted(hostname, whitelist):
                continue

            seen_domains.add(hostname)
            valid_rules.append(normalized)

    updated_time = time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime())
    header = [
        "# Title: Custom Unified Hosts",
        f"# Date: {updated_time}",
        f"# Number of unique domains: {len(valid_rules):,}",
        "# Sources:",
    ]
    for name, url in active_sources:
        header.append(f"#   - {name}: {url}")
    header.append("# ===============================================================\n")

    OUTPUT_FILE.write_text(
        "\n".join(header + valid_rules) + "\n",
        encoding="UTF-8",
    )
    print(f"合併完成，共寫入 {len(valid_rules):,} 筆不重複網域至 {OUTPUT_FILE}")


if __name__ == "__main__":
    main()
