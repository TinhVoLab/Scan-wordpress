"""Shared scan control: cancellation, and recognizing responses that block the scanner."""
import re
from typing import Dict, Optional


class ScanCancelled(BaseException):
    """The operator stopped the scan. A BaseException so the scanners' broad
    `except Exception` blocks cannot swallow it and keep sending requests."""


# Titles of anti-bot interstitials. Matched against the whole <title>, so an article
# that merely mentions one of these phrases is not mistaken for a block page.
_BLOCK_TITLES = re.compile(
    r"^\s*(just a moment\.*|attention required! \| cloudflare|ddos-guard|"
    r"sucuri website firewall.*|you are being redirected\.*|checking your browser.*|"
    r"please wait\.* \| cloudflare|one moment, please\.*|bot verification)\s*$", re.I)
# Scripts that only the interstitial itself carries. Cloudflare's /cdn-cgi/challenge-platform/
# path is deliberately absent: it is also injected into normal pages.
_BLOCK_MARKERS = re.compile(r"_cf_chl_opt|sucuri_cloudproxy_js|Incapsula incident ID", re.I)


def is_challenge(headers: Optional[Dict], body: Optional[str]) -> bool:
    """Whether a response is an anti-bot page rather than the site's own content, whatever its status."""
    if any(k.lower() == "cf-mitigated" for k in (headers or {})):
        return True
    head = (body or "")[:65536]
    title = re.search(r"<title[^>]*>(.*?)</title>", head, re.I | re.S)
    return bool((title and _BLOCK_TITLES.match(title.group(1))) or _BLOCK_MARKERS.search(head))


def landing_problem(status: int, headers: Optional[Dict], body: Optional[str]) -> Optional[str]:
    """Why the start page cannot be assessed (message for the operator), or None if it can."""
    if is_challenge(headers, body) or status in (403, 406, 429):
        return (f"Website đang chặn máy quét (HTTP {status}), nên không thể đánh giá. "
                "Hãy nhờ bên quản trị cho phép địa chỉ IP của máy này trên tường lửa, rồi quét lại.")
    if status == 401:
        return "Website yêu cầu đăng nhập (HTTP 401), nên không thể đánh giá."
    if status >= 500:
        return f"Website đang lỗi máy chủ (HTTP {status}). Hãy quét lại khi website hoạt động bình thường."
    if status >= 400:
        return f"Địa chỉ đã nhập trả về lỗi HTTP {status}. Hãy kiểm tra lại đường dẫn."
    return None
