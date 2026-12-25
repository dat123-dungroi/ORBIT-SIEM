import requests
from typing import Dict, Any, Optional
from app.config import settings

class ElasticsearchService:
    def __init__(self):
        self.base_url = settings.ES_URL.rstrip("/")
        self.auth = (settings.ES_USER, settings.ES_PASS)
        self.verify = settings.ES_CA_CERT if settings.ES_CA_CERT else True
        self.timeout = 10

    def ping(self) -> bool:
        try:
            r = requests.get(f"{self.base_url}/", auth=self.auth, verify=self.verify, timeout=self.timeout)
            return r.status_code == 200
        except Exception:
            return False

    def search(self, index: str, query: Dict[str, Any]) -> Dict[str, Any]:
        r = requests.post(
            f"{self.base_url}/{index}/_search",
            auth=self.auth,
            verify=self.verify,
            json=query,
            timeout=self.timeout,
        )
        r.raise_for_status()
        return r.json()

    def index_doc(self, index: str, doc: Dict[str, Any], doc_id: Optional[str] = None, refresh: str = "wait_for") -> Dict[str, Any]:
        url = f"{self.base_url}/{index}/_doc/{doc_id}" if doc_id else f"{self.base_url}/{index}/_doc"
        method = requests.put if doc_id else requests.post
        r = method(url, auth=self.auth, verify=self.verify, json=doc, params={"refresh": refresh}, timeout=self.timeout)
        r.raise_for_status()
        return r.json()

    def get_doc(self, index: str, doc_id: str) -> Optional[Dict[str, Any]]:
        r = requests.get(f"{self.base_url}/{index}/_doc/{doc_id}", auth=self.auth, verify=self.verify, timeout=self.timeout)
        if r.status_code == 404:
            return None
        r.raise_for_status()
        data = r.json()
        return data.get("_source") if data.get("found") else None

    def update_doc(self, index: str, doc_id: str, partial: Dict[str, Any], refresh: str = "wait_for") -> Dict[str, Any]:
        r = requests.post(
            f"{self.base_url}/{index}/_update/{doc_id}",
            auth=self.auth,
            verify=self.verify,
            json={"doc": partial},
            params={"refresh": refresh},
            timeout=self.timeout,
        )
        r.raise_for_status()
        return r.json()

es_service = ElasticsearchService()
