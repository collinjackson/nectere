// Device crypto: the vendored MIT `e2e` module compiled to WebAssembly (crypto-wasm/), which
// web/index.html loads as `window.nectereCrypto` before the app starts.
import 'dart:convert';
import 'dart:js_interop';

@JS('nectereCrypto.generateDevice')
external JSString _generateDevice();

@JS('nectereCrypto.deviceInfo')
external JSString _deviceInfo(JSString secret);

@JS('nectereCrypto.deviceCode')
external JSString _deviceCode(JSString encryptionKey, JSString signingKey);

@JS('nectereCrypto.approveDevice')
external JSString _approveDevice(JSString secret, JSString approverId, JSString deviceId,
    JSString encryptionKey, JSString signingKey, JSString holdersJson);

class DeviceKeys {
  DeviceKeys(this.secret, this.encryptionKey, this.signingKey, this.code);
  final String secret;
  final String encryptionKey;
  final String signingKey;
  final String code;
}

DeviceKeys generateDevice() {
  final m = jsonDecode(_generateDevice().toDart) as Map<String, dynamic>;
  return DeviceKeys(m['secret'], m['encryptionKey'], m['signingKey'], m['code']);
}

DeviceKeys deviceFromSecret(String secret) {
  final m = jsonDecode(_deviceInfo(secret.toJS).toDart) as Map<String, dynamic>;
  return DeviceKeys(secret, m['encryptionKey'], m['signingKey'], m['code']);
}

String deviceCode(String encryptionKey, String? signingKey) {
  try {
    return _deviceCode(encryptionKey.toJS, (signingKey ?? '').toJS).toDart;
  } catch (_) {
    return '????';
  }
}

/// Signs the approval and seals the handover. Returns `{signature, handover}`.
Map<String, dynamic> approveDevice({
  required String secret,
  required String approverId,
  required String deviceId,
  required String encryptionKey,
  required String signingKey,
  required List<Map<String, dynamic>> holders,
}) {
  final out = _approveDevice(secret.toJS, approverId.toJS, deviceId.toJS, encryptionKey.toJS,
      signingKey.toJS, jsonEncode(holders).toJS);
  return jsonDecode(out.toDart) as Map<String, dynamic>;
}

@JS('nectereCrypto.openHandover')
external JSString _openHandover(JSString secret, JSString deviceId, JSString approverId,
    JSString sealed, JSString approverEncryptionKey, JSString approverSigningKey);

/// Opens the handover sealed to this device. Returns `{signedByApprover, approverCode, payload}`.
Map<String, dynamic> openHandover({
  required String secret,
  required String deviceId,
  required String approverId,
  required String sealed,
  required String approverEncryptionKey,
  required String approverSigningKey,
}) {
  final out = _openHandover(secret.toJS, deviceId.toJS, approverId.toJS, sealed.toJS,
      approverEncryptionKey.toJS, approverSigningKey.toJS);
  return jsonDecode(out.toDart) as Map<String, dynamic>;
}

@JS('nectereCrypto.openEvents')
external JSString _openEvents(
    JSString secret, JSString deviceId, JSString threadId, JSString copiesJson, JSString eventsJson);

/// Opens a page of sealed events. `copies` maps key version → {lockedKey, signature, senderSigningKey}.
/// Returns one `{seq, plaintext}` or `{seq, error}` per event.
List<Map<String, dynamic>> openEvents({
  required String secret,
  required String deviceId,
  required String threadId,
  required Map<String, Map<String, String>> copies,
  required List<dynamic> events,
}) {
  final out = _openEvents(
      secret.toJS, deviceId.toJS, threadId.toJS, jsonEncode(copies).toJS, jsonEncode(events).toJS);
  return (jsonDecode(out.toDart) as List).cast<Map<String, dynamic>>();
}

@JS('nectereCrypto.sealCommand')
external JSString _sealCommand(JSString secret, JSString senderId, JSString runnerId, JSString runnerEncryptionKey,
    JSString threadId, JSString actionJson, JSNumber expiresAt, JSBoolean waits);

/// A Code command for the computer running a session, sealed to it and signed by this device:
/// the envelope for `POST /v1/threads/{id}/commands`. With [waits], it waits for a computer that is
/// asleep (signed as `nexus-code-command-v2`; [expiresAt] up to 24 hours ahead).
Map<String, dynamic> sealCommand({
  required String secret,
  required String senderId,
  required String runnerId,
  required String runnerEncryptionKey,
  required String threadId,
  required Map<String, dynamic> action,
  required int expiresAt,
  bool waits = false,
}) {
  final out = _sealCommand(secret.toJS, senderId.toJS, runnerId.toJS, runnerEncryptionKey.toJS, threadId.toJS,
      jsonEncode(action).toJS, expiresAt.toJS, waits.toJS);
  return jsonDecode(out.toDart) as Map<String, dynamic>;
}
