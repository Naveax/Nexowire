"""Private native-host composition of the EXISTING supervisor transports.

No CLI, config discovery, authority adapter, grant, new route, or signer.
Load only from the independently verified, closed native runtime inventory.
The native launcher must supply the exact four already-owned pipe ends,
current enrollment and independently provisioned TLS/signing identities.
"""
from __future__ import annotations
import importlib.util
import os
import ssl
import stat
import sys
import threading
from pathlib import Path
from urllib.parse import urlsplit

# Exact sibling, not sys.path search or a caller-selected module.
_path = Path(__file__).with_name('protected-supervisor-transport.py')
_spec = importlib.util.spec_from_file_location('_nx_existing_supervisor_transport', _path)
if _spec is None or _spec.loader is None or _spec.name in sys.modules:
    raise RuntimeError('HOST_TRANSPORT_IMPORT_DENIED')
transport = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = transport
_spec.loader.exec_module(transport)


class HostEffectComposition:
    """One native-held worker, one existing private effect exchange and one
    existing mTLS observer. No fallback to NativeWorker/subprocess launch.
    This owns transport lifetime only; no terminal or product-effect grant.
    Native peer provenance/retirement remain mandatory outside this class.
    """
    def __init__(self, enrollment, scope, consent, signer, native_channel,
                 product_read_fd, product_write_fd, observer_address,
                 observer_tls, provider_endpoint, provider_tls, provider_pin):
        t = transport
        t.need(type(enrollment) is t.Enrollment and
               type(native_channel) is t.NativeHostChannel and
               type(consent) is t.SignerPin and type(signer) is t.SignerPin)
        fds = (native_channel.read_fd, native_channel.write_fd,
               product_read_fd, product_write_fd)
        t.need(all(type(fd) is int and fd >= 0 for fd in fds) and
               len(set(fds)) == 4 and all(
                   not os.get_inheritable(fd) and stat.S_ISFIFO(os.fstat(fd).st_mode)
                   for fd in fds))
        # Require the enrolled observer and provider TLS policies before
        # consuming any descriptor or opening a listener.
        t.need(all(type(ctx) is ssl.SSLContext and
                   ctx.verify_mode == ssl.CERT_REQUIRED and
                   ctx.minimum_version == ssl.TLSVersion.TLSv1_3 and
                   ctx.maximum_version == ssl.TLSVersion.TLSv1_3
                   for ctx in (observer_tls, provider_tls)))
        t.need(provider_tls.check_hostname and
               observer_tls.protocol == ssl.PROTOCOL_TLS_SERVER and
               provider_tls.protocol == ssl.PROTOCOL_TLS_CLIENT)
        u = urlsplit(provider_endpoint)
        t.need(u.scheme == 'https' and u.hostname and u.port and
               u.path == '/v1/lifecycle/ordinary-writer' and
               not (u.username or u.password or u.query or u.fragment) and
               t.is_digest(provider_pin) and provider_pin not in
               (enrollment.witness_spki_sha256, consent.spki_sha256, signer.spki_sha256))
        self._lock = threading.Lock()
        self._started = False
        self._cancelled = False
        self.supervisor = t.EffectSupervisor(enrollment, scope, consent, signer,
                                             native_host=native_channel)
        self.observer = None
        try:
            self.observer = t.CustodyServer(observer_address, observer_tls,
                                            self.supervisor)
            self.exchange = t.PrivateEffectExchange(self.supervisor,
                provider_endpoint, provider_tls, provider_pin,
                product_read_fd, product_write_fd)
        except BaseException:
            if self.observer is not None:
                self.observer.server_close()
            self.supervisor.cancel()
            raise

    def cancel(self):
        with self._lock:
            self._cancelled = True
        self.exchange.cancel()

    def serve(self):
        with self._lock:
            transport.need(not self._started and not self._cancelled)
            self._started = True
        observer_thread = threading.Thread(target=self.observer.serve_forever,
                                           kwargs={'poll_interval': .05},
                                           daemon=True)
        observer_thread.start()
        try:
            self.exchange.serve()
        finally:
            # No local effect, no settlement or release inference from EOF.
            self.cancel()
            self.observer.shutdown()
            self.observer.server_close()
            observer_thread.join(2)
        return {'status': 'TRANSPORT_CLOSED_UNKNOWN',
                'effectAuthorized': False, 'settlementAuthorized': False}
