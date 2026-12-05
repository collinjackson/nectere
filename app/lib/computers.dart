// Starting sessions on your computers. A computer running `nexus devices serve` (or the desktop app)
// publishes a signed presence; this browser seals a request to it through the server and opens the
// signed, sealed reply. The protocol code is the `nexus` repo's own (web/computers.js, built from
// app/computers/), which boot.js loads as `window.nectereComputers`; this file does the HTTP calls.
import 'dart:async';
import 'dart:convert';
import 'dart:js_interop';
import 'dart:js_interop_unsafe';

import 'api.dart';
import 'crypto.dart';
import 'sessions.dart' show Me;


class ComputerError implements Exception {
  ComputerError(this.message);
  final String message;
  @override
  String toString() => message;
}

/// Calls `window.nectereComputers[name]` with [input] as JSON: its result, or a [ComputerError].
Future<dynamic> _run(String name, Map<String, dynamic> input) async {
  final module = globalContext['nectereComputers'] as JSObject;
  final promise = module.callMethod<JSPromise<JSString>>(name.toJS, jsonEncode(input).toJS);
  final out = jsonDecode((await promise.toDart).toDart) as Map<String, dynamic>;
  if (out.containsKey('error')) throw ComputerError('${out['error']}');
  return out['ok'];
}

class Computer {
  Computer(this.raw);
  final Map<String, dynamic> raw;
  String get id => raw['computerId'] as String;
  String get name => raw['name'] as String;
  String get runnerDeviceId => raw['runnerDeviceId'] as String;
  bool get ready => raw['ready'] == true;
  bool can(String capability) => (raw['capabilities'] as List).contains(capability);
  Map<String, dynamic> get presence => raw['presence'] as Map<String, dynamic>;
}

/// A folder the computer offers (`nexus devices folders add`), with its default agent settings.
class Project {
  Project(this.raw);
  final Map<String, dynamic> raw;
  String get id => raw['id'] as String;
  String get name => raw['name'] as String;
  String get location => (raw['locationHint'] as String?) ?? '';
  String get revision => raw['revision'] as String;
  Map<String, dynamic> get settings => raw['settings'] as Map<String, dynamic>;
}

/// A connection link read from `nexus devices phone`, ready to send.
class Invitation {
  Invitation(this.raw);
  final Map<String, dynamic> raw;
  String get computerName => raw['computerName'] as String;
  String get inviterDeviceId => raw['inviterDeviceId'] as String;
  int get version => raw['version'] as int;
}

class Computers {
  Computers(this.api, this.me, this.devices);
  final Api api;
  final Me me;
  final List<Device> devices;
  Map<String, dynamic>? _scope;

  Map<String, dynamic> get _me => {
        'secret': me.secret,
        'deviceId': me.id,
        'devices': [for (final d in devices) d.raw],
      };

  /// The account the computer protocol names: this server's address, the tenant and the person.
  Future<Map<String, dynamic>> scope() async {
    if (_scope != null) return _scope!;
    final who = await api.whoami();
    // The address the computer signed in with: scheme, host and port, with no path or trailing slash.
    return _scope = {'gateway': api.base.origin, 'tenantId': who['tenantId'], 'personId': who['userId']};
  }

  /// The computers signed by one of your trusted devices.
  Future<List<Computer>> list() async {
    final listed = await api.computers();
    final out = await _run('readComputers', {'me': _me, 'scope': await scope(), 'computers': listed['computers'] ?? []});
    return [for (final c in out as List) Computer(c as Map<String, dynamic>)];
  }

  /// Sends [operation] to [computer] and waits for its answer (at most about 40 seconds).
  Future<Map<String, dynamic>> ask(Computer computer, Map<String, dynamic> operation) async {
    final envelope = await _run('sealRequest', {'me': _me, 'scope': await scope(), 'presence': computer.presence, 'operation': operation})
        as Map<String, dynamic>;
    final id = envelope['id'] as String;
    var receipt = await api.submitComputerRequest(computer.id, envelope);
    final until = DateTime.now().add(const Duration(seconds: 40));
    while (receipt['reply'] == null) {
      final state = receipt['state'];
      if (state == 'expired') {
        throw ComputerError(operation['kind'] == 'startSession'
            ? 'The computer did not answer in time. If a session started anyway, it will show in your list.'
            : 'The computer did not answer in time. Is `nexus devices serve` running there?');
      }
      if (DateTime.now().isAfter(until)) throw ComputerError('The computer did not answer in time.');
      await Future<void>.delayed(const Duration(milliseconds: 700));
      receipt = await api.computerRequest(computer.id, id);
    }
    final result = await _run('openReply', {'me': _me, 'request': envelope, 'reply': receipt['reply']}) as Map<String, dynamic>;
    if (result['kind'] == 'refused') throw ComputerError('The computer refused: ${result['message']}');
    return result;
  }

  Future<List<Project>> projects(Computer computer) async {
    final result = await ask(computer, {'kind': 'describeProjects'});
    return [for (final p in (result['projects'] as List? ?? [])) Project(p as Map<String, dynamic>)];
  }

  /// Starts a session in [project] with a first message. Resolves to the new session's thread id.
  Future<String> start(Computer computer, Project project, String text) async {
    final result = await ask(computer, {'kind': 'startSession', 'projectId': project.id, 'revision': project.revision, 'text': text});
    final thread = result['threadId'];
    if (result['kind'] == 'created' && thread is String) return thread;
    if (result['kind'] == 'uncertain') {
      throw ComputerError('The computer could not tell whether the session started. Check your sessions before trying again.');
    }
    if (result['kind'] == 'choicesChanged') throw ComputerError('The folder\'s settings changed on the computer. Choose it again.');
    throw ComputerError('The computer answered unexpectedly (${result['kind']}).');
  }

  // Connecting this browser to a computer (`nexus devices phone`), needed when its owner turned on
  // control for connected devices only.

  Future<Invitation> readLink(String link) async =>
      Invitation(await _run('readLink', {'link': link}) as Map<String, dynamic>);

  /// This browser's comparison code: the computer shows the same one before you approve there.
  String get code {
    final mine = devices.where((d) => d.id == me.id).firstOrNull;
    return mine == null ? '' : deviceCode(mine.encryptionKey, mine.signingKey ?? '');
  }

  /// Sends the request to connect. Resolves to the sealed request, for [waitForApproval].
  Future<Map<String, dynamic>> requestConnection(Invitation invitation) async {
    final envelope = await _run('sealPairing', {'me': _me, 'scope': await scope(), 'invitation': invitation.raw})
        as Map<String, dynamic>;
    await api.submitPairing(invitation.inviterDeviceId, envelope);
    return envelope;
  }

  /// Waits until the computer approves (true) or the link expires or is cancelled (false).
  Future<bool> waitForApproval(Invitation invitation, Map<String, dynamic> envelope, {bool Function()? cancelled}) async {
    final expires = DateTime.fromMillisecondsSinceEpoch(invitation.raw['expiresAt'] as int);
    while (DateTime.now().isBefore(expires) && !(cancelled?.call() ?? false)) {
      await Future<void>.delayed(const Duration(seconds: 2));
      final listed = await api.pairingRequests(invitation.inviterDeviceId);
      final mine = (listed['requests'] as List? ?? [])
          .cast<Map<String, dynamic>>()
          .where((r) => (r['envelope'] as Map?)?['id'] == envelope['id'])
          .firstOrNull;
      if (mine == null) continue;
      final decision = mine['decision'];
      if (decision != null) {
        final state = await _run('checkDecision', {'invitation': invitation.raw, 'envelope': envelope, 'decision': decision});
        return state == 'approved';
      }
      // Links of version 1 carry no signed decision: the computer marks the request finished.
      if (invitation.version == 1 && mine['state'] == 'finished') return true;
    }
    return false;
  }
}
