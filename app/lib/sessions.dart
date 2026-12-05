// Synced sessions: the list, and one session decrypted in this browser.
//
// The server stores sealed events and, per device, a copy of each thread's content key locked to
// that device and signed by the device that sent it. This browser checks each copy's signature
// against the sender's key in the trusted device list, unlocks it, and opens the events. The server
// never sees the plaintext.
import 'dart:async';
import 'dart:convert';

import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';

import 'api.dart';
import 'markdown.dart';
import 'readable.dart';
import 'crypto.dart' as crypto;

/// This browser's device, as the sessions views need it.
class Me {
  Me(this.id, this.secret);
  final String id;
  final String secret;
}

class SessionsCard extends StatefulWidget {
  const SessionsCard({super.key, required this.api, required this.me, required this.devices});
  final Api api;
  final Me me;
  final List<Device> devices;

  @override
  State<SessionsCard> createState() => _SessionsCardState();
}

class _SessionsCardState extends State<SessionsCard> {
  List<Map<String, dynamic>> threads = [];
  Timer? timer;
  String? error;

  @override
  void initState() {
    super.initState();
    _load();
    timer = Timer.periodic(const Duration(seconds: 5), (_) => _load());
  }

  @override
  void dispose() {
    timer?.cancel();
    super.dispose();
  }

  Future<void> _load() async {
    try {
      final t = await widget.api.threads();
      if (mounted) {
        setState(() {
          threads = t;
          error = null;
        });
      }
    } catch (e) {
      if (mounted) setState(() => error = '$e');
    }
  }

  @override
  Widget build(BuildContext context) {
    return Card(
      // Each title, text and control is its own accessibility node (Card merges them by default).
      semanticContainer: false,
      
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
          Text('Sessions', style: Theme.of(context).textTheme.titleLarge),
          if (error != null) Text(error!, style: TextStyle(color: Theme.of(context).colorScheme.error)),
          if (threads.isEmpty)
            const Padding(
              padding: EdgeInsets.only(top: 8),
              child: Text('No synced sessions yet. Run `nexus claude` on a paired computer.'),
            ),
          for (final t in threads)
            ListTile(
              contentPadding: EdgeInsets.zero,
              leading: Icon(t['status'] == 'running' ? Icons.play_circle : Icons.chat_bubble_outline),
              title: Text('${t['agent'] ?? 'session'} · ${(t['lastSeq'] ?? -1) + 1} events'),
              subtitle: Text('${t['status'] ?? ''} · ${t['updatedAt']}'),
              trailing: const Icon(Icons.chevron_right),
              onTap: () => Navigator.of(context).push(MaterialPageRoute(
                builder: (_) => SessionPage(api: widget.api, me: widget.me, devices: widget.devices, threadId: t['threadId']),
              )),
            ),
        ]),
      ),
    );
  }
}

class SessionPage extends StatefulWidget {
  const SessionPage({super.key, required this.api, required this.me, required this.devices, required this.threadId});
  final Api api;
  final Me me;
  final List<Device> devices;
  final String threadId;

  @override
  State<SessionPage> createState() => _SessionPageState();
}

class _SessionPageState extends State<SessionPage> {
  /// Opened events in order: the decoded event, or an error for one that would not open.
  final List<({int seq, Map<String, dynamic>? event, String? error})> rows = [];
  final Map<String, Map<String, String>> copies = {};
  Map<String, dynamic>? thread; // title, project_name, ... from the plaintext envelope
  int lastSeq = -1;
  String? error;
  Timer? timer;
  bool busy = false;

  // Phone control: the session's lease, and what this page sent.
  Map<String, dynamic>? control; // {runnerDeviceId, enabled, expiresAt, serverTime}
  int controlFetchedAt = 0; // local ms when `control` arrived (to run on the server's clock)
  final composer = TextEditingController();
  String? lastCommandId;
  String? lastCommandState;
  String? controlNote;

  @override
  void initState() {
    super.initState();
    _poll();
    timer = Timer.periodic(const Duration(seconds: 2), (_) => _poll());
  }

  @override
  void dispose() {
    timer?.cancel();
    composer.dispose();
    super.dispose();
  }

  /// Now, by the server's clock (as Nexus's clients time a command's expiry).
  int _serverNow() {
    final c = control;
    final local = DateTime.now().millisecondsSinceEpoch;
    if (c == null || c['serverTime'] is! num) return local;
    return (c['serverTime'] as num).toInt() + (local - controlFetchedAt);
  }

  bool get _controllable {
    final c = control;
    return c != null &&
        c['enabled'] == true &&
        c['runnerDeviceId'] is String &&
        c['expiresAt'] is num &&
        (c['expiresAt'] as num) > _serverNow();
  }

  Future<void> _pollControl() async {
    try {
      final c = await widget.api.control(widget.threadId);
      controlFetchedAt = DateTime.now().millisecondsSinceEpoch;
      String? state;
      if (lastCommandId != null) {
        final cmd = await widget.api.commandState(widget.threadId, lastCommandId!);
        state = cmd['state'] as String?;
      }
      if (mounted) {
        setState(() {
          control = c;
          if (state != null) lastCommandState = state;
        });
      }
    } catch (_) {
      // A thread with no lease, or an older server: the controls stay hidden.
    }
  }

  /// Seals and sends a command to the computer running this session.
  Future<void> _command(Map<String, dynamic> action) async {
    final c = control;
    if (!_controllable || c == null) return;
    final runnerId = c['runnerDeviceId'] as String;
    final runner = widget.devices.where((d) => d.id == runnerId && d.state == 'trusted').firstOrNull;
    if (runner == null) {
      setState(() => controlNote = 'The computer running this session is not one of your trusted devices.');
      return;
    }
    try {
      final envelope = crypto.sealCommand(
        secret: widget.me.secret,
        senderId: widget.me.id,
        runnerId: runnerId,
        runnerEncryptionKey: runner.encryptionKey,
        threadId: widget.threadId,
        action: action,
        expiresAt: _serverNow() + 60000,
      );
      final sent = await widget.api.sendCommand(widget.threadId, envelope);
      setState(() {
        lastCommandId = envelope['id'] as String;
        lastCommandState = (sent['state'] as String?) ?? 'queued';
        controlNote = null;
        if (action['kind'] == 'send') composer.clear();
      });
    } catch (e) {
      setState(() => controlNote = 'Not sent: $e');
    }
  }

  /// Approvals the agent is waiting on in the current turn (as Nexus's phone works them out).
  List<Map<String, dynamic>> get _pendingApprovals {
    final pending = <String, Map<String, dynamic>>{};
    for (final r in rows) {
      final e = r.event;
      if (e == null) continue;
      switch (e['kind']) {
        case 'approval':
          pending['${e['requestId']}'] = e;
        case 'approvalResolved':
          pending.remove('${e['requestId']}');
        case 'turnEnd' || 'turnStart':
          pending.clear();
      }
    }
    return pending.values.toList();
  }

  Future<void> _poll() async {
    unawaited(_pollControl());
    if (busy) return;
    busy = true;
    try {
      while (true) {
        final page = await widget.api.events(widget.threadId, after: lastSeq);
        final events = (page['events'] as List).cast<Map<String, dynamic>>();
        if (events.isEmpty) break;
        await _fetchCopies(events);
        final opened = crypto.openEvents(
          secret: widget.me.secret,
          deviceId: widget.me.id,
          threadId: widget.threadId,
          copies: copies,
          events: events.map((e) => {'seq': e['seq'], 'keyVersion': e['keyVersion'], 'sealed': e['sealed']}).toList(),
        );
        setState(() {
          for (final o in opened) {
            final seq = o['seq'] as int;
            if (o['plaintext'] case final String p) {
              final envelope = jsonDecode(p) as Map<String, dynamic>;
              thread = (envelope['thread'] as Map?)?.cast<String, dynamic>() ?? thread;
              final ev = envelope['event_json'];
              rows.add((seq: seq, event: (ev is String ? jsonDecode(ev) : ev) as Map<String, dynamic>, error: null));
            } else {
              rows.add((seq: seq, event: null, error: o['error'] as String?));
            }
            lastSeq = seq;
          }
          error = null;
        });
        if (page['more'] != true) break;
      }
    } catch (e) {
      if (mounted) setState(() => error = '$e');
    } finally {
      busy = false;
    }
  }

  /// This device's key copy for each key version on the page, with the sender's signing key from the
  /// trusted device list.
  Future<void> _fetchCopies(List<Map<String, dynamic>> events) async {
    final versions = events.map((e) => e['keyVersion']).whereType<int>().toSet();
    for (final v in versions) {
      if (copies.containsKey('$v')) continue;
      final copy = await widget.api.threadKey(widget.threadId, widget.me.id, v);
      final sender = widget.devices.where((d) => d.id == copy['senderDeviceId'] && d.state == 'trusted').firstOrNull;
      if (sender?.signingKey == null) {
        throw 'The key for this session was sent by a device this browser does not trust.';
      }
      copies['$v'] = {
        'lockedKey': copy['lockedKey'] as String,
        'signature': copy['signature'] as String,
        'senderSigningKey': sender!.signingKey!,
      };
    }
  }

  @override
  Widget build(BuildContext context) {
    final title = (thread?['title'] as String?) ?? 'Session';
    final project = thread?['project_name'] as String?;
    return Scaffold(
      appBar: AppBar(title: Text(project == null ? title : '$title · $project')),
      body: Center(
        child: ConstrainedBox(
          constraints: const BoxConstraints(maxWidth: 760),
          child: ListView(padding: const EdgeInsets.all(12), children: [
            if (error != null)
              Card(
      // Each title, text and control is its own accessibility node (Card merges them by default).
      semanticContainer: false,
      
                color: Theme.of(context).colorScheme.errorContainer,
                child: Padding(padding: const EdgeInsets.all(12), child: Text(error!)),
              ),
            Padding(
              padding: const EdgeInsets.only(bottom: 8),
              child: Text('End-to-end encrypted. Opened in this browser.', style: Theme.of(context).textTheme.bodySmall),
            ),
            for (final r in rows) _EventRow(seq: r.seq, event: r.event, error: r.error),
            if (_controllable)
              for (final a in _pendingApprovals) _approvalCard(context, a),
            const SizedBox(height: 12),
            _controls(context),
          ]),
        ),
      ),
    );
  }

  Widget _approvalCard(BuildContext context, Map<String, dynamic> a) {
    final id = '${a['requestId']}';
    void answer(String decision) =>
        _command({'kind': 'approve', 'requestId': id, 'decision': decision, 'message': null, 'answers': null});
    return Card(
      // Each title, text and control is its own accessibility node (Card merges them by default).
      semanticContainer: false,
      
      color: Theme.of(context).colorScheme.tertiaryContainer,
      child: Padding(
        padding: const EdgeInsets.all(12),
        child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
          Text('The agent asks to use ${a['tool']}', style: Theme.of(context).textTheme.titleSmall),
          if (a['description'] is String) Text(a['description'] as String),
          const SizedBox(height: 8),
          Wrap(spacing: 8, children: [
            FilledButton(onPressed: () => answer('allow'), child: const Text('Allow')),
            OutlinedButton(onPressed: () => answer('allowSession'), child: const Text('Allow for this session')),
            TextButton(onPressed: () => answer('deny'), child: const Text('Deny')),
          ]),
        ]),
      ),
    );
  }

  void _send() {
    final text = composer.text.trim();
    if (text.isNotEmpty) _command({'kind': 'send', 'text': text});
  }

  Widget _controls(BuildContext context) {
    final t = Theme.of(context).textTheme;
    if (!_controllable) {
      return Text(
        control == null
            ? 'Remote control appears here while this session runs on a computer that allows it.'
            : 'The computer running this session is offline, or has phone control turned off.',
        style: t.bodySmall,
      );
    }
    return Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
      Row(children: [
        Expanded(
          // Enter sends; Shift+Enter starts a new line. Keys that finish an IME composition pass through.
          child: Focus(
            onKeyEvent: (node, event) {
              final enter = event.logicalKey == LogicalKeyboardKey.enter || event.logicalKey == LogicalKeyboardKey.numpadEnter;
              if (!enter || event is KeyUpEvent || HardwareKeyboard.instance.isShiftPressed) return KeyEventResult.ignored;
              if (composer.value.isComposingRangeValid) return KeyEventResult.ignored;
              _send();
              return KeyEventResult.handled;
            },
            child: TextField(
              controller: composer,
              minLines: 1,
              maxLines: 6,
              decoration: const InputDecoration(hintText: 'Message the agent', border: OutlineInputBorder()),
            ),
          ),
        ),
        const SizedBox(width: 8),
        IconButton.filled(tooltip: 'Send', icon: const Icon(Icons.send), onPressed: _send),
        const SizedBox(width: 4),
        IconButton.outlined(tooltip: 'Stop', icon: const Icon(Icons.stop), onPressed: () => _command({'kind': 'stop'})),
      ]),
      if (lastCommandState != null)
        Padding(padding: const EdgeInsets.only(top: 4), child: Semantics(container: true, liveRegion: true, child: Text('Last command: $lastCommandState', style: t.bodySmall))),
      if (controlNote != null) Padding(padding: const EdgeInsets.only(top: 4), child: Semantics(container: true, liveRegion: true, child: Text(controlNote!))),
    ]);
  }
}

/// One event, drawn by kind. Kinds this view does not know show as a small label.
class _EventRow extends StatelessWidget {
  const _EventRow({required this.seq, required this.event, required this.error});
  final int seq;
  final Map<String, dynamic>? event;
  final String? error;

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context);
    final c = t.colorScheme;
    final e = event;
    if (e == null) return _note(context, 'event $seq could not be opened: $error', c.error);
    final kind = e['kind'] as String? ?? '?';
    switch (kind) {
      case 'user':
        return _bubble(context, e['text'] as String? ?? '', c.primaryContainer, Alignment.centerRight);
      case 'text':
        return _bubble(context, e['text'] as String? ?? '', c.surfaceContainerHighest, Alignment.centerLeft, markdown: true);
      case 'thinking':
        return ExpansionTile(
          title: Text('Thinking', style: t.textTheme.bodySmall),
          children: [Text(e['text'] as String? ?? '')],
        );
      case 'tool':
        return _block(context, '⚙ ${e['name']}', _summarize(e['input']));
      case 'toolResult':
        final out = e['output'] as String? ?? '';
        return _block(context, e['isError'] == true ? '✗ result' : '✓ result', out, error: e['isError'] == true);
      case 'approval':
        return _block(context, '? approval: ${e['tool']}', e['description'] as String? ?? _summarize(e['input']));
      case 'approvalResolved':
        return _note(context, 'approval ${e['decision']}', c.outline);
      case 'session':
        final bits = [e['model'], e['via'], if (e['resumed'] == true) 'resumed'].whereType<String>().join(' · ');
        return _note(context, 'session started${bits.isEmpty ? '' : ' · $bits'}', c.outline);
      case 'turnEnd':
        final cost = e['costUsd'];
        return _note(context, 'turn ${e['status']}${cost is num && cost > 0 ? ' · \$${cost.toStringAsFixed(4)}' : ''}', c.outline);
      case 'notice':
        return _note(context, e['text'] as String? ?? 'notice', c.outline);
      case 'error':
        final detail = e['detail'];
        return _note(context, '${e['text'] ?? 'error'}${detail is String && detail.isNotEmpty ? ': $detail' : ''}', c.error);
      case 'turnStart':
      case 'usage':
        return const SizedBox.shrink();
      default:
        return _note(context, kind, c.outline);
    }
  }

  static String _summarize(Object? input) {
    if (input is Map && input['command'] is String) return input['command'] as String;
    if (input is Map && input['file_path'] is String) return input['file_path'] as String;
    final s = const JsonEncoder.withIndent('  ').convert(input);
    return s.length > 600 ? '${s.substring(0, 600)}…' : s;
  }

  Widget _bubble(BuildContext context, String text, Color color, Alignment align, {bool markdown = false}) => Align(
        alignment: align,
        child: Container(
          margin: const EdgeInsets.symmetric(vertical: 4),
          padding: const EdgeInsets.all(12),
          constraints: const BoxConstraints(maxWidth: 600),
          decoration: BoxDecoration(color: color, borderRadius: BorderRadius.circular(12)),
          child: markdown ? MarkdownText(text) : ReadableText(text),
        ),
      );

  Widget _block(BuildContext context, String head, String body, {bool error = false}) {
    final t = Theme.of(context);
    final short = body.length > 1200 ? '${body.substring(0, 1200)}…' : body;
    return Container(
      margin: const EdgeInsets.symmetric(vertical: 4),
      padding: const EdgeInsets.all(10),
      decoration: BoxDecoration(
        border: Border.all(color: error ? t.colorScheme.error : t.colorScheme.outlineVariant),
        borderRadius: BorderRadius.circular(8),
      ),
      child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
        Text(head, style: t.textTheme.labelMedium),
        if (short.isNotEmpty) ...[
          const SizedBox(height: 4),
          ReadableText(short, style: t.textTheme.bodySmall?.copyWith(fontFamily: 'monospace')),
        ],
      ]),
    );
  }

  Widget _note(BuildContext context, String text, Color color) => Padding(
        padding: const EdgeInsets.symmetric(vertical: 4),
        child: Text(text, style: Theme.of(context).textTheme.bodySmall?.copyWith(color: color)),
      );
}
