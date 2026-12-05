// The Nexus wire protocol, as nectere-server speaks it. The app is served by the server it talks
// to, so requests are same-origin.
import 'dart:convert';

import 'package:http/http.dart' as http;

class ApiError implements Exception {
  ApiError(this.status, this.code, this.message);
  final int status;
  final String? code;
  final String message;
  @override
  String toString() => code == null ? message : '$message ($code)';
}

class Device {
  Device(this.raw);
  final Map<String, dynamic> raw;
  String get id => raw['id'] as String;
  String get name => (raw['name'] as String?) ?? '';
  String get state => (raw['state'] as String?) ?? '';
  String get encryptionKey => raw['encryptionKey'] as String;
  String? get signingKey => raw['signingKey'] as String?;
}

class DeviceLogin {
  DeviceLogin(this.deviceCode, this.userCode, this.verificationUri, this.interval);
  final String deviceCode;
  final String userCode;
  final String verificationUri;
  final int interval;
}

class Api {
  Api(this.base, {this.token});
  final Uri base;
  String? token;

  Map<String, String> get _headers => {
        'content-type': 'application/json',
        if (token != null) 'authorization': 'Bearer $token',
      };

  Future<Map<String, dynamic>> _send(String method, String path, [Object? body]) async {
    final uri = base.resolve(path);
    final res = method == 'GET'
        ? await http.get(uri, headers: _headers)
        : await http.post(uri, headers: _headers, body: jsonEncode(body ?? {}));
    final decoded = res.body.isEmpty ? <String, dynamic>{} : jsonDecode(res.body);
    if (res.statusCode >= 400) {
      final e = decoded is Map ? decoded['error'] : null;
      if (e is Map) throw ApiError(res.statusCode, e['code'] as String?, '${e['message']}');
      throw ApiError(res.statusCode, null, 'HTTP ${res.statusCode}');
    }
    return decoded as Map<String, dynamic>;
  }

  Future<DeviceLogin> startLogin() async {
    final m = await _send('POST', '/v1/auth/device', {'client_id': 'nectere-web'});
    return DeviceLogin(m['device_code'], m['user_code'],
        (m['verification_uri_complete'] ?? m['verification_uri']) as String, (m['interval'] as num?)?.toInt() ?? 5);
  }

  /// Returns the access token once approved, or null while still pending.
  Future<String?> pollLogin(DeviceLogin login) async {
    try {
      final m = await _send('POST', '/v1/auth/token', {
        'device_code': login.deviceCode,
        'grant_type': 'urn:ietf:params:oauth:grant-type:device_code',
      });
      return m['access_token'] as String;
    } on ApiError catch (e) {
      if (e.code == 'authorization_pending' || e.code == 'slow_down') return null;
      rethrow;
    }
  }

  Future<Map<String, dynamic>> whoami() => _send('GET', '/v1/auth/whoami');

  Future<List<Device>> devices() async {
    final m = await _send('GET', '/v1/devices');
    return [for (final d in (m['devices'] as List)) Device(d as Map<String, dynamic>)];
  }

  Future<Device> registerDevice(String name, String encryptionKey, String signingKey) async =>
      Device(await _send('POST', '/v1/devices', {
        'name': name,
        'kind': 'device',
        'encryptionKey': encryptionKey,
        'signingKey': signingKey,
      }));

  Future<Device> approveDevice(String id, String approverId, String signature, String handover) async =>
      Device(await _send('POST', '/v1/devices/$id/approve', {
        'approverDeviceId': approverId,
        'signature': signature,
        'handover': handover,
      }));

  Future<List<Map<String, dynamic>>> threads() async =>
      ((await _send('GET', '/v1/threads'))['threads'] as List).cast<Map<String, dynamic>>();

  /// A page of sealed events after [after] (-1 for the start).
  Future<Map<String, dynamic>> events(String thread, {int after = -1}) =>
      _send('GET', '/v1/threads/$thread/events?after=$after&limit=500');

  /// This device's locked copy of a thread's content key at [version].
  Future<Map<String, dynamic>> threadKey(String thread, String device, int version) =>
      _send('GET', '/v1/threads/$thread/keys?device=$device&version=$version');

  // Computers: starting sessions on a computer that runs `nexus devices serve` (see computers.dart).
  Future<Map<String, dynamic>> computers() => _send('GET', '/v1/computers');
  Future<Map<String, dynamic>> submitComputerRequest(String computer, Map<String, dynamic> envelope) =>
      _send('POST', '/v1/computers/$computer/requests', envelope);
  Future<Map<String, dynamic>> computerRequest(String computer, String id) =>
      _send('GET', '/v1/computers/$computer/requests/$id');
  Future<Map<String, dynamic>> submitPairing(String inviter, Map<String, dynamic> envelope) =>
      _send('POST', '/v1/devices/$inviter/pairing-requests', envelope);
  Future<Map<String, dynamic>> pairingRequests(String inviter) => _send('GET', '/v1/devices/$inviter/pairing-requests');

  Future<Map<String, dynamic>> _call(String method, String path, [Object? body]) async {
    final uri = base.resolve(path);
    final res = switch (method) {
      'DELETE' => await http.delete(uri, headers: _headers),
      'PUT' => await http.put(uri, headers: _headers, body: jsonEncode(body ?? {})),
      _ => throw ArgumentError(method),
    };
    if (res.statusCode >= 400) {
      final decoded = res.body.isEmpty ? null : jsonDecode(res.body);
      final e = decoded is Map ? decoded['error'] : null;
      if (e is Map) throw ApiError(res.statusCode, e['code'] as String?, '${e['message']}');
      throw ApiError(res.statusCode, null, 'HTTP ${res.statusCode}');
    }
    return res.body.isEmpty ? {} : jsonDecode(res.body) as Map<String, dynamic>;
  }

  // nectere's own endpoints: passkeys and people.
  Future<List<Map<String, dynamic>>> passkeys() async =>
      ((await _send('GET', '/nectere/v1/passkeys'))['passkeys'] as List).cast<Map<String, dynamic>>();
  Future<Map<String, dynamic>> passkeyBegin() => _send('POST', '/nectere/v1/passkeys/register/begin');
  Future<Map<String, dynamic>> passkeyFinish(String challengeId, String name, Map<String, dynamic> credential) =>
      _send('POST', '/nectere/v1/passkeys/register/finish', {'challengeId': challengeId, 'name': name, 'credential': credential});
  Future<void> removePasskey(String id) => _call('DELETE', '/nectere/v1/passkeys/$id');

  /// Everyone on the server; throws ApiError 403 unless the caller is the owner.
  Future<List<Map<String, dynamic>>> accounts() async =>
      ((await _send('GET', '/nectere/v1/accounts'))['accounts'] as List).cast<Map<String, dynamic>>();
  Future<Map<String, dynamic>> createInvite() => _send('POST', '/nectere/v1/invites');
  Future<void> removeAccount(String id) => _call('DELETE', '/nectere/v1/accounts/$id');
  Future<void> setPassword(String password) => _call('PUT', '/nectere/v1/password', {'password': password});

  // Phone control of a running session.
  Future<Map<String, dynamic>> control(String thread) => _send('GET', '/v1/threads/$thread/control');
  Future<Map<String, dynamic>> sendCommand(String thread, Map<String, dynamic> envelope) =>
      _send('POST', '/v1/threads/$thread/commands', envelope);
  Future<Map<String, dynamic>> commandState(String thread, String id) =>
      _send('GET', '/v1/threads/$thread/commands/$id');
}
