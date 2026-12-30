import threading
import queue
import time
from typing import Set, Dict, List
from urllib.parse import urljoin, urlparse
import re

from backend.scan_control import ScanCancelled

try:
    from bs4 import BeautifulSoup
    BS4_AVAILABLE = True
except ImportError:
    BeautifulSoup = None
    BS4_AVAILABLE = False

class AssetMapper:
    """
    High-Signal Asset Discovery Engine.
    Performs multi-threaded BFS crawling to map internal structure and assets.
    """
    def __init__(self, client, max_urls=50, max_depth=2, threads=5):
        self.client = client
        self.max_urls = max_urls
        self.max_depth = max_depth
        self.threads = threads
        self.visited: Set[str] = set()
        self.results: Dict[str, List] = {
            "pages": [],
            "scripts": [],
            "styles": [],
            "images": [],
            "external": [],
            "broken": [],
            # Injection points for the active XSS/SQLi checks
            "param_urls": [],
            "forms": []
        }
        self.graph_data = {"nodes": [], "links": []}
        self.lock = threading.Lock()

    def is_internal(self, url, base_domain):
        parsed = urlparse(url)
        return parsed.netloc == '' or parsed.netloc == base_domain

    def clean_url(self, url):
        return url.split('#')[0].rstrip('/')

    def scan(self, start_url):
        base_domain = urlparse(start_url).netloc
        q = queue.Queue()
        q.put((start_url, 0)) # (url, depth)
        self.visited.add(self.clean_url(start_url))
        
        # Initial node
        self.graph_data["nodes"].append({"id": start_url, "type": "PAGE", "label": "Home"})

        active_threads = []
        
        def worker():
            # Drain until the queue stays empty; the URL budget is enforced when enqueueing,
            # so every URL that was counted as visited is actually fetched
            while True:
                try:
                    current_url, depth = q.get(timeout=2)
                except queue.Empty:
                    break

                if depth > self.max_depth:
                    q.task_done()
                    continue

                try:
                    status, headers, body = self.client.get(current_url)
                except ScanCancelled:
                    return  # the scan thread raises on its own next request
                
                if status != 200:
                    with self.lock:
                        self.results["broken"].append({"url": current_url, "status": status})
                    q.task_done()
                    continue

                soup = BeautifulSoup(body, 'html.parser')
                
                # Extract Assets
                self._extract_assets(soup, current_url, base_domain)
                self._extract_injection_points(soup, current_url, base_domain)

                # Extract Links for deeper crawling
                if depth < self.max_depth:
                    for a in soup.find_all('a', href=True):
                        full_url = urljoin(current_url, a['href'])
                        if urlparse(full_url).scheme not in ('http', 'https'):
                            continue
                        clean = self.clean_url(full_url)
                        
                        if self.is_internal(full_url, base_domain) and clean not in self.visited:
                            if len(self.visited) < self.max_urls:
                                with self.lock:
                                    self.visited.add(clean)
                                    self.graph_data["nodes"].append({"id": clean, "type": "PAGE", "label": clean.replace(f"https://{base_domain}", "")})
                                    self.graph_data["links"].append({"source": current_url, "target": clean})
                                q.put((full_url, depth + 1))
                
                q.task_done()

        for _ in range(self.threads):
            t = threading.Thread(target=worker)
            t.start()
            active_threads.append(t)

        for t in active_threads:
            t.join()

        return self.results, self.graph_data

    def _extract_injection_points(self, soup, current_url, base_domain):
        with self.lock:
            for a in soup.find_all('a', href=True):
                href = urljoin(current_url, a['href']).split('#')[0]
                parsed = urlparse(href)
                if parsed.query and parsed.scheme in ('http', 'https') and self.is_internal(href, base_domain) \
                        and href not in self.results["param_urls"] and len(self.results["param_urls"]) < 30:
                    self.results["param_urls"].append(href)
            for form in soup.find_all('form'):
                if (form.get('method') or 'get').lower() != 'get' or len(self.results["forms"]) >= 10:
                    continue
                action = urljoin(current_url, form.get('action') or current_url).split('#')[0]
                if not self.is_internal(action, base_domain):
                    continue
                params = {}
                for inp in form.find_all(['input', 'textarea', 'select']):
                    kind = (inp.get('type') or 'text').lower()
                    if inp.get('name') and kind not in ('submit', 'button', 'image', 'file', 'password', 'hidden'):
                        params[inp['name']] = inp.get('value') or 'test'
                entry = {"url": action, "params": params}
                if params and entry not in self.results["forms"]:
                    self.results["forms"].append(entry)

    def _extract_assets(self, soup, current_url, base_domain):
        # Scripts
        for s in soup.find_all('script', src=True):
            src = urljoin(current_url, s['src'])
            with self.lock:
                if src not in [x['url'] for x in self.results["scripts"]]:
                    asset_type = "INTERNAL_JS" if self.is_internal(src, base_domain) else "EXTERNAL_JS"
                    self.results["scripts"].append({"url": src, "type": asset_type})
                    # Add to graph
                    self.graph_data["nodes"].append({"id": src, "type": "SCRIPT", "sub": asset_type})
                    self.graph_data["links"].append({"source": current_url, "target": src})

        # Images
        for img in soup.find_all('img', src=True):
            src = urljoin(current_url, img['src'])
            with self.lock:
                if src not in [x['url'] for x in self.results["images"]]:
                    self.results["images"].append({"url": src})

        # External Links
        for a in soup.find_all('a', href=True):
            href = urljoin(current_url, a['href'])
            if not self.is_internal(href, base_domain):
                with self.lock:
                    ext_domain = urlparse(href).netloc
                    if ext_domain and ext_domain not in [x['domain'] for x in self.results["external"]]:
                        self.results["external"].append({"domain": ext_domain, "url": href})
                        self.graph_data["nodes"].append({"id": ext_domain, "type": "EXTERNAL", "label": ext_domain})
                        self.graph_data["links"].append({"source": current_url, "target": ext_domain})
