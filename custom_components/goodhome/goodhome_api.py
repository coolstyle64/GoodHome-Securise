"""GoodHome API Client."""
import logging
import requests
import time
import math
import re
from urllib.parse import urlsplit
from threading import RLock
from functools import wraps

_LOGGER = logging.getLogger(__name__)

BASE_URL = "https://shkf02.goodhome.com"
ALLOWED_HOST = "shkf02.goodhome.com"
_ID_PATTERN = re.compile(r"[A-Za-z0-9_:.~-]{1,256}")
# Only endpoints used by the original integration are allowed.
_ENDPOINTS = {
    "POST": re.compile(r"/v1/auth/(?:login|refresh)"),
    "GET": re.compile(r"/(?:socket\.io-v2/|v1/users/[A-Za-z0-9_:.~-]+/devices|v1/devices/[A-Za-z0-9_:.~-]+/)"),
    "PATCH": re.compile(r"/v1/devices/[A-Za-z0-9_:.~-]+/state"),
}


class GoodHomeAPIError(Exception):
    """API error containing only a sanitized message."""


class GoodHomeAuthError(GoodHomeAPIError):
    """Cloud rejected credentials or session."""


class GoodHomeSecurityError(GoodHomeAPIError):
    """A network request violated the explicit outbound policy."""


def _identifier(value):
    """Reject separators, percent escapes, traversal, query fragments and URLs."""
    if not isinstance(value, str) or not _ID_PATTERN.fullmatch(value) or value in {".", ".."}:
        raise GoodHomeSecurityError("Invalid GoodHome identifier")
    return value


def _request(method, url, *, headers=None, json=None, params=None, timeout=10):
    """Send credentials only to the fixed GoodHome HTTPS origin; never follow redirects."""
    parts = urlsplit(url)
    pattern = _ENDPOINTS.get(method)
    if (
        parts.scheme != "https" or parts.netloc != ALLOWED_HOST
        or url != BASE_URL + parts.path
        or parts.query or parts.fragment or not pattern or not pattern.fullmatch(parts.path)
        or any(segment in {".", ".."} for segment in parts.path.split("/"))
        or (params is not None and parts.path != "/socket.io-v2/")
        or (headers and any(key.lower() == "host" for key in headers))
    ):
        raise GoodHomeSecurityError("Blocked request outside the GoodHome API allowlist")
    try:
        with requests.Session() as session:
            # No environment proxies, netrc credentials or alternate CA bundles.
            session.trust_env = False
            response = session.request(
                method, url, headers=headers, json=json, params=params,
                timeout=timeout, allow_redirects=False, verify=True,
            )
    except requests.RequestException:
        # Request exceptions may include the URL, SID, or identifiers.
        raise GoodHomeAPIError("GoodHome HTTPS request failed") from None
    if 300 <= response.status_code < 400 and not (method == "GET" and response.status_code == 304):
        raise GoodHomeSecurityError("GoodHome HTTP redirect blocked")
    return response


def _safe_status(response):
    """Check HTTP status without putting URLs or response content in logs."""
    if response.status_code in (401, 403):
        raise GoodHomeAuthError("GoodHome authentication failed")
    if not 200 <= response.status_code < 300:
        raise GoodHomeAPIError(f"Unexpected GoodHome HTTP status: {response.status_code}")


def _locked(method):
    @wraps(method)
    def wrapper(self, *args, **kwargs):
        with self._lock:
            return method(self, *args, **kwargs)
    return wrapper


def _temperature(value):
    """Enforce the existing thermostat limits before a cloud write."""
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or not 7 <= value <= 30:
        raise GoodHomeAPIError("Temperature outside the supported 7–30 °C range")
    return round(float(value), 1)


class GoodHomeAPI:
    """Class to communicate with GoodHome API."""
    
    def __init__(self, user_id, token, email=None, password=None):
        """Initialize the API client."""
        self._lock = RLock()
        self.user_id = user_id
        self.token = token
        self.refresh_token = None
        self.email = email
        self.password = password
        self.sid = None
        self.token_expiry = None
        # Cache pour ETag/Last-Modified (gestion du 304)
        self._cache = {}
        self._etags = {}
        self._last_modified = {}
    
    def _is_token_expired(self):
        """Check if token is expired or about to expire."""
        if self.token_expiry is None:
            return False
        # Rafraîchir 1 heure avant l'expiration
        return time.time() > (self.token_expiry - 3600)
    
    @_locked
    def login(self):
        """Login with email and password to get a new token."""
        if not self.email or not self.password:
            _LOGGER.error("Email or password not provided for login")
            return False
        
        try:
            url = f"{BASE_URL}/v1/auth/login"
            headers = {
                "accept": "application/json",
                "content-type": "application/json",
                "user-agent": "GoodHome/2010301 CFNetwork/3826.600.41 Darwin/24.6.0",
                "accept-language": "fr-FR,fr;q=0.9",
                "accept-encoding": "gzip, deflate, br"
            }
            
            data = {
                "email": self.email,
                "password": self.password
            }
            
            response = _request("POST", url, headers=headers, json=data, timeout=10)
            _safe_status(response)
            result = response.json()
            
            if isinstance(result, dict) and isinstance(result.get("token"), str) and result["token"]:
                self.user_id = _identifier(result.get("id"))
                self.token = result["token"]
                self.refresh_token = result.get("refresh_token")
                # Le token expire dans 24h
                self.token_expiry = time.time() + 86400
                _LOGGER.info("Successfully logged in and obtained new token")
                return True
            
            _LOGGER.error("No token in login response")
            return False
            
        except Exception as e:
            _LOGGER.error("GoodHome API operation failed (%s)", type(e).__name__)
            return False
    
    @_locked
    def refresh_access_token(self):
        """Refresh the access token using refresh_token."""
        if not self.refresh_token:
            _LOGGER.warning("No refresh token available, attempting full login")
            return self.login()
        
        try:
            url = f"{BASE_URL}/v1/auth/refresh"
            headers = {
                "accept": "application/json",
                "content-type": "application/json",
                "user-agent": "GoodHome/2010301 CFNetwork/3826.600.41 Darwin/24.6.0",
                "accept-language": "fr-FR,fr;q=0.9",
                "accept-encoding": "gzip, deflate, br"
            }
            
            data = {
                "refresh_token": self.refresh_token
            }
            
            response = _request("POST", url, headers=headers, json=data, timeout=10)
            _safe_status(response)
            result = response.json()
            
            if isinstance(result, dict) and isinstance(result.get("token"), str) and result["token"]:
                self.token = result["token"]
                self.refresh_token = result.get("refresh_token", self.refresh_token)
                self.token_expiry = time.time() + 86400
                _LOGGER.info("Successfully refreshed token")
                return True
            
            _LOGGER.error("No token in refresh response")
            return False
            
        except GoodHomeAuthError:
            return self.login()
        except Exception as e:
            _LOGGER.error("GoodHome token refresh failed (%s)", type(e).__name__)
            return False
        
    def _generate_t_param(self):
        """Generate a t parameter similar to Socket.io."""
        alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz-_"
        timestamp = int(time.time() * 1000)
        result = ""
        num = timestamp
        
        for _ in range(7):
            idx = num % 64
            result = alphabet[idx] + result
            num = num // 64
        
        return result
    
    def _connect_socket(self, retry=True):
        """Establish Socket.io connection and get SID."""
        if retry and self._is_token_expired() and not self.refresh_access_token():
            return False
        try:
            t_param = self._generate_t_param()
            url = f"{BASE_URL}/socket.io-v2/"
            params = {"EIO": 3, "transport": "polling", "userId": _identifier(self.user_id), "t": t_param}
            
            headers = {
                "accept": "*/*",
                "accept-encoding": "gzip, deflate, br",
                "user-agent": "GoodHome/2010301 CFNetwork/3826.600.41 Darwin/24.6.0",
                "accept-language": "fr-FR,fr;q=0.9",
                "authorization": f"Bearer {self.token}"
            }
            
            response = _request("GET", url, headers=headers, params=params, timeout=10)
            _safe_status(response)
            
            # Extract SID from response
            response_text = response.text
            if '"sid":"' in response_text:
                sid_start = response_text.find('"sid":"') + 7
                sid_end = response_text.find('"', sid_start)
                self.sid = response_text[sid_start:sid_end]
                
                # Maintain connection
                t_param2 = self._generate_t_param()
                url2 = f"{BASE_URL}/socket.io-v2/"
                params2 = {**params, "t": t_param2, "sid": _identifier(self.sid)}
                _safe_status(_request("GET", url2, headers=headers, params=params2, timeout=10))
                
                return True
            
            _LOGGER.error("Failed to get SID from response")
            return False
            
        except GoodHomeAuthError:
            if retry and self.refresh_access_token():
                return self._connect_socket(retry=False)
            return False
        except Exception as e:
            _LOGGER.error("GoodHome socket connection failed (%s)", type(e).__name__)
            return False
    
    def _get_headers(self):
        """Get headers for API v1 requests (with access-token like official app)."""
        return {
            "accept": "application/json",
            "user-agent": "GoodHome/2010301 CFNetwork/3826.600.41 Darwin/24.6.0",
            "accept-language": "fr-FR,fr;q=0.9",
            "accept-encoding": "gzip, deflate, br",
            "access-token": self.token  # Utilisé par l'app officielle au lieu de Authorization: Bearer
        }
    
    @_locked
    def get_devices(self):
        """Get all devices with 304 Not Modified support."""
        try:
            # Establish Socket.io connection first
            if not self._connect_socket():
                _LOGGER.error("Failed to establish Socket.io connection")
                raise GoodHomeAPIError("GoodHome device polling failed")
            
            url = f"{BASE_URL}/v1/users/{_identifier(self.user_id)}/devices"
            headers = self._get_headers()
            
            # Ajouter les headers de cache si disponibles
            cache_key = f"devices_{self.user_id}"
            if cache_key in self._etags:
                headers["If-None-Match"] = self._etags[cache_key]
            if cache_key in self._last_modified:
                headers["If-Modified-Since"] = self._last_modified[cache_key]
            
            response = _request("GET", url, headers=headers, timeout=10)
            
            # Gérer le 304 Not Modified
            if response.status_code == 304:
                if cache_key in self._cache:
                    return self._cache[cache_key]
                else:
                    # Cache vide mais 304 reçu, forcer le rechargement
                    _LOGGER.warning("Received 304 but no cache available, forcing reload")
                    headers.pop("If-None-Match", None)
                    headers.pop("If-Modified-Since", None)
                    response = _request("GET", url, headers=headers, timeout=10)
            
            # Si 401, rafraîchir le token et réessayer
            if response.status_code == 401:
                _LOGGER.warning("Received 401, refreshing token...")
                if self.refresh_access_token():
                    # Réessayer avec le nouveau token
                    if not self._connect_socket():
                        raise GoodHomeAPIError("GoodHome device polling failed")
                    headers = self._get_headers()
                    # Ré-ajouter les headers de cache
                    if cache_key in self._etags:
                        headers["If-None-Match"] = self._etags[cache_key]
                    if cache_key in self._last_modified:
                        headers["If-Modified-Since"] = self._last_modified[cache_key]
                    response = _request("GET", url, headers=headers, timeout=10)
                    
                    # Gérer à nouveau le 304 après refresh du token
                    if response.status_code == 304:
                        _LOGGER.debug("Received 304 after token refresh, using cached data")
                        if cache_key in self._cache:
                            return self._cache[cache_key]
                else:
                    _LOGGER.error("Failed to refresh token after 401")
                    raise GoodHomeAPIError("GoodHome device polling failed")
            
            _safe_status(response)
            
            data = response.json()
            
            if not isinstance(data, dict) or not isinstance(data.get("devices"), list):
                raise GoodHomeAPIError("Invalid GoodHome devices response")
            devices = []
            if "devices" in data:
                for device in data["devices"]:
                    devices.append({
                        "id": _identifier(device.get("_id")),
                        "name": device.get("name"),
                        "type": device.get("type"),
                        "connected": device.get("connected", False),
                        "state": device.get("state", {})
                    })
            
            # Stocker les headers de cache pour les prochaines requêtes
            if "ETag" in response.headers:
                self._etags[cache_key] = response.headers["ETag"]
            if "Last-Modified" in response.headers:
                self._last_modified[cache_key] = response.headers["Last-Modified"]
            
            # Mettre à jour le cache
            self._cache[cache_key] = devices
            
            return devices
            
        except Exception as e:
            _LOGGER.error("GoodHome device polling failed (%s)", type(e).__name__)
            raise GoodHomeAPIError("GoodHome device polling failed") from None
    
    @_locked
    def get_device(self, device_id):
        """Get a specific device with 304 Not Modified support."""
        try:
            if not self._connect_socket():
                return None
            
            url = f"{BASE_URL}/v1/devices/{_identifier(device_id)}/"
            headers = self._get_headers()
            
            # Ajouter les headers de cache si disponibles
            cache_key = f"device_{device_id}"
            if cache_key in self._etags:
                headers["If-None-Match"] = self._etags[cache_key]
            if cache_key in self._last_modified:
                headers["If-Modified-Since"] = self._last_modified[cache_key]
            
            response = _request("GET", url, headers=headers, timeout=10)
            
            # Gérer le 304 Not Modified
            if response.status_code == 304:
                if cache_key in self._cache:
                    return self._cache[cache_key]
            
            _safe_status(response)
            
            # Stocker les headers de cache
            if "ETag" in response.headers:
                self._etags[cache_key] = response.headers["ETag"]
            if "Last-Modified" in response.headers:
                self._last_modified[cache_key] = response.headers["Last-Modified"]
            
            device = response.json()
            result = {
                "id": device.get("_id"),
                "name": device.get("name"),
                "type": device.get("type"),
                "connected": device.get("connected", False),
                "state": device.get("state", {})
            }
            
            # Mettre à jour le cache
            self._cache[cache_key] = result
            
            return result
            
        except Exception as e:
            _LOGGER.error("GoodHome API operation failed (%s)", type(e).__name__)
            return None
    
    def _invalidate_cache(self, device_id=None):
        """Invalidate cache for a device or all devices."""
        if device_id:
            # Invalider le cache pour un appareil spécifique
            cache_key = f"device_{device_id}"
            for cache in (self._cache, self._etags, self._last_modified):
                cache.pop(f"devices_{self.user_id}", None)
            if cache_key in self._cache:
                del self._cache[cache_key]
            if cache_key in self._etags:
                del self._etags[cache_key]
            if cache_key in self._last_modified:
                del self._last_modified[cache_key]
        else:
            # Invalider tout le cache
            self._cache.clear()
            self._etags.clear()
            self._last_modified.clear()
    
    @_locked
    def set_target_temperature(self, device_id, temperature):
        """Set target temperature for a device."""
        try:
            if not self._connect_socket():
                return False
            
            url = f"{BASE_URL}/v1/devices/{_identifier(device_id)}/state"
            headers = self._get_headers()
            headers["content-type"] = "application/json"
            
            # Utiliser le format parameters avec overrideTemp et targetMode
            data = {
                "parameters": {
                    "overrideTemp": _temperature(temperature),
                    "targetMode": 8  # Mode confort par défaut lors du changement de température
                }
            }
            
            response = _request("PATCH", url, headers=headers, json=data, timeout=10)
            
            # Invalider le cache après modification
            self._invalidate_cache(device_id)
            
            # Si 401, rafraîchir le token et réessayer
            if response.status_code == 401:
                _LOGGER.warning("Received 401, refreshing token...")
                if self.refresh_access_token():
                    if not self._connect_socket():
                        return False
                    headers = self._get_headers()
                    headers["content-type"] = "application/json"
                    response = _request("PATCH", url, headers=headers, json=data, timeout=10)
                else:
                    return False
            
            _safe_status(response)
            
            _LOGGER.debug("GoodHome command accepted by API")
            return True
            
        except Exception as e:
            _LOGGER.error("GoodHome API operation failed (%s)", type(e).__name__)
            return False
    
    @_locked
    def set_mode(self, device_id, mode):
        """Set mode for a device."""
        if type(mode) is not int or mode not in {0, 1, 2, 3, 5, 8, 9, 10, 12, 30, 60, 61, 70}:
            return False
        try:
            if not self._connect_socket():
                return False
            
            url = f"{BASE_URL}/v1/devices/{_identifier(device_id)}/state"
            headers = self._get_headers()
            headers["content-type"] = "application/json"
            
            # Utiliser le format parameters
            data = {
                "parameters": {
                    "targetMode": mode
                }
            }
            
            response = _request("PATCH", url, headers=headers, json=data, timeout=10)
            
            # Invalider le cache après modification
            self._invalidate_cache(device_id)
            
            # Si 401, rafraîchir le token et réessayer
            if response.status_code == 401:
                _LOGGER.warning("Received 401, refreshing token...")
                if self.refresh_access_token():
                    if not self._connect_socket():
                        return False
                    headers = self._get_headers()
                    headers["content-type"] = "application/json"
                    response = _request("PATCH", url, headers=headers, json=data, timeout=10)
                else:
                    return False
            
            _safe_status(response)
            
            _LOGGER.debug("GoodHome command accepted by API")
            return True
            
        except Exception as e:
            _LOGGER.error("GoodHome API operation failed (%s)", type(e).__name__)
            return False
    
    @_locked
    def identify_device(self, device_id):
        """Make the device beep for identification."""
        try:
            if not self._connect_socket():
                return False
            
            url = f"{BASE_URL}/v1/devices/{_identifier(device_id)}/state"
            headers = self._get_headers()
            headers["content-type"] = "application/json"
            
            # Envoyer la commande ping
            data = {
                "parameters": {
                    "ping": 1
                }
            }
            
            response = _request("PATCH", url, headers=headers, json=data, timeout=10)
            
            # Si 401, rafraîchir le token et réessayer
            if response.status_code == 401:
                _LOGGER.warning("Received 401, refreshing token...")
                if self.refresh_access_token():
                    if not self._connect_socket():
                        return False
                    headers = self._get_headers()
                    headers["content-type"] = "application/json"
                    response = _request("PATCH", url, headers=headers, json=data, timeout=10)
                else:
                    return False
            
            _safe_status(response)
            
            _LOGGER.debug("GoodHome command accepted by API")
            return True
            
        except Exception as e:
            _LOGGER.error("GoodHome API operation failed (%s)", type(e).__name__)
            return False
    
    @_locked
    def set_parameter(self, device_id, parameter_name, value):
        """Set only the parameters exposed by the original switch/select entities."""
        if parameter_name == "targetMode":
            return self.set_mode(device_id, value)
        if parameter_name not in {"window", "occupancyStatus", "selfLearning", "noprog"} or not isinstance(value, bool):
            return False
        try:
            if not self._connect_socket():
                return False
            
            url = f"{BASE_URL}/v1/devices/{_identifier(device_id)}/state"
            headers = self._get_headers()
            headers["content-type"] = "application/json"
            
            # L'API GoodHome attend des booléens JSON (true/false) pour les switches
            # et des nombres pour les autres paramètres
            data = {
                "parameters": {
                    parameter_name: value  # Envoyer directement: bool reste bool, int reste int
                }
            }
            
            response = _request("PATCH", url, headers=headers, json=data, timeout=10)
            
            # Invalider le cache après modification
            self._invalidate_cache(device_id)
            
            # Si 401, rafraîchir le token et réessayer
            if response.status_code == 401:
                _LOGGER.warning("Received 401, refreshing token...")
                if self.refresh_access_token():
                    if not self._connect_socket():
                        return False
                    headers = self._get_headers()
                    headers["content-type"] = "application/json"
                    response = _request("PATCH", url, headers=headers, json=data, timeout=10)
                else:
                    return False
            
            _safe_status(response)
            
            _LOGGER.debug("GoodHome command accepted by API")
            return True
            
        except Exception as e:
            _LOGGER.error("GoodHome API operation failed (%s)", type(e).__name__)
            return False
    
    @_locked
    def set_temperature_setpoint(self, device_id, temp_type, temperature):
        """Set a temperature setpoint (comfTemp, ecoTemp, antifTemp)."""
        if temp_type not in {"comfTemp", "ecoTemp", "antifTemp"}:
            return False
        try:
            if not self._connect_socket():
                return False
            
            url = f"{BASE_URL}/v1/devices/{_identifier(device_id)}/state"
            headers = self._get_headers()
            headers["content-type"] = "application/json"
            
            # L'API attend des températures en float avec 1 décimale
            data = {
                "parameters": {
                    temp_type: _temperature(temperature)
                }
            }
            
            response = _request("PATCH", url, headers=headers, json=data, timeout=10)
            
            # Invalider le cache après modification
            self._invalidate_cache(device_id)
            
            # Si 401, rafraîchir le token et réessayer
            if response.status_code == 401:
                _LOGGER.warning("Received 401, refreshing token...")
                if self.refresh_access_token():
                    if not self._connect_socket():
                        return False
                    headers = self._get_headers()
                    headers["content-type"] = "application/json"
                    response = _request("PATCH", url, headers=headers, json=data, timeout=10)
                else:
                    return False
            
            _safe_status(response)
            
            _LOGGER.debug("GoodHome command accepted by API")
            return True
            
        except Exception as e:
            _LOGGER.error("GoodHome API operation failed (%s)", type(e).__name__)
            return False
