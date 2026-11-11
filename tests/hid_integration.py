#!/usr/bin/env python3
"""Independent python-fido2 checks against the Go test's short-lived HID device."""
import hashlib
import sys
import time
from threading import Event, Timer

from fido2.attestation import PackedAttestation
from fido2.ctap import CtapError
from fido2.ctap1 import ApduError, Ctap1
from fido2.ctap2 import Ctap2
from fido2.hid import CtapHidDevice

name = sys.argv[1]
device = None
for _ in range(50):
    for candidate in CtapHidDevice.list_devices():
        if candidate.descriptor.product_name == name:
            device = candidate
            break
        candidate.close()
    if device:
        break
    time.sleep(0.1)
assert device, f"test HID device {name} not discovered"
print("discovered", device.descriptor.product_name, "serial", device.descriptor.serial_number)
for n in [0, 1, 57, 58, 116, 1024]:
    print("ping", n, flush=True)
    data = b"x" * n
    assert device.ping(data) == data
u2f = Ctap1(device)
assert u2f.get_version() == "U2F_V2"
ctap = Ctap2(device, strict_cbor=True)
assert ctap.info.options["rk"] and ctap.info.options["uv"]
assert "FIDO_2_0" in ctap.info.versions
rp = "tpm-fido.integration.test"
hash1 = hashlib.sha256(b"test registration challenge").digest()
hash2 = hashlib.sha256(b"test assertion challenge").digest()
registered = []
for user in [b"first", b"second"]:
    att = ctap.make_credential(hash1, {"id": rp, "name": "Integration test"},
                               {"id": user, "name": user.decode()},
                               [{"type": "public-key", "alg": -7}],
                               options={"rk": True, "uv": True})
    assert att.auth_data.is_user_verified() and att.auth_data.is_user_present()
    PackedAttestation().verify(att.att_stmt, att.auth_data, hash1)
    registered.append(att.auth_data.credential_data)
assert len(registered) == 2
assertions = ctap.get_assertions(rp, hash2, options={"uv": True})
assert len(assertions) == 2
previous = 0
for assertion in assertions:
    credential = next(c for c in registered if c.credential_id == assertion.credential["id"])
    assertion.verify(hash2, credential.public_key)
    assert assertion.auth_data.is_user_verified()
    assert assertion.auth_data.counter > previous
    previous = assertion.auth_data.counter
    assert assertion.user["id"] in [b"first", b"second"]
for _ in range(2):
    a = ctap.get_assertion(rp, hash2,
        [{"type": "public-key", "id": registered[0].credential_id}], options={"uv": True})
    a.verify(hash2, registered[0].public_key)
    assert a.auth_data.counter > previous
    previous = a.auth_data.counter
try:
    ctap.make_credential(hash1, {"id": rp}, {"id": b"first"},
                        [{"type": "public-key", "alg": -7}],
                        exclude_list=[{"type": "public-key", "id": registered[0].credential_id}])
    raise AssertionError("excluded credential accepted")
except CtapError as e:
    assert e.code == CtapError.ERR.CREDENTIAL_EXCLUDED
# The fixture waits for cancellation on this RP and must emit keepalives meanwhile.
event = Event()
timer = Timer(0.5, event.set)
timer.start()
try:
    ctap.make_credential(hash1, {"id": "cancel.integration.test"}, {"id": b"test"},
                        [{"type": "public-key", "alg": -7}], options={"uv": True}, event=event)
    raise AssertionError("cancelled credential accepted")
except CtapError as e:
    assert e.code == CtapError.ERR.KEEPALIVE_CANCEL
finally:
    timer.cancel()
assert device.ping(b"after cancellation") == b"after cancellation"
# Legacy enrollment/signature and CTAP2 use of a U2F credential must both work.
app = hashlib.sha256(rp.encode()).digest()
reg = u2f.register(hash1, app)
reg.verify(app, hash1)
try:
    u2f.authenticate(hash2, app, reg.key_handle, check_only=True)
    raise AssertionError("check-only did not request presence")
except ApduError as e:
    assert e.code == 0x6985
sig = u2f.authenticate(hash2, app, reg.key_handle)
sig.verify(app, hash2, reg.public_key)
from fido2.cose import ES256
legacy = ctap.get_assertion(rp, hash2, [{"type": "public-key", "id": reg.key_handle}], options={"uv": True})
legacy.verify(hash2, ES256.from_ctap1(reg.public_key))
print("PASS: strict CBOR, discoverable passkeys, packed attestation, assertions, counters, exclusion, cancellation, U2F interoperability")
device.close()
