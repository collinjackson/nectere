// Synced sessions: the list, and one session decrypted in this browser and driven from it.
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
import 'live.dart';
import 'markdown.dart';
import 'readable.dart';
import 'crypto.dart' as crypto;

/// This browser's device, as the sessions views need it.
class Me {
  Me(this.id, this.secret);
  final String id;
  final String secret;
}

typedef EventRow = ({int seq, Map<String, dynamic>? event, String? error});

/// One session, decrypted as far as it has been read. Reading more appends; nothing is read twice.
class SessionData extends ChangeNotifier {
  SessionData(this.hub, this.threadId);
  final Sessions hub;
  final String threadId;

  final List<EventRow> rows = [];
  final Map<String, Map<String, String>> _copies = {};
  Map<String, dynamic>? thread; // title, project_name, ... from the plaintext envelope
  int lastSeq = -1;
  String? error;
  bool synced = false; // read to the end at least once
  bool _busy = false;
  bool _again = false;

  /// What the list calls this session: its title, else the first thing the person asked.
  String? get title {
    final t = thread?['title'];
    if (t is String && t.trim().isNotEmpty) return t.trim();
    for (final r in rows) {
      final e = r.event;
      if (e?['kind'] == 'user' && e?['text'] is String) {
        final line = (e!['text'] as String).trim().split('\n').first;
        if (line.isNotEmpty) return line.length > 80 ? '${line.substring(0, 80)}…' : line;
      }
    }
    return null;
  }

  String? get project => thread?['project_name'] as String?;

  /// Approvals the agent is waiting on in the current turn (as Nexus's phone works them out).
  List<Map<String, dynamic>> get pendingApprovals {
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

  /// Reads and opens the events after [lastSeq]. A call while one runs makes that one read again.
  Future<void> sync() async {
    if (_busy) {
      _again = true;
      return;
    }
    _busy = true;
    try {
      do {
        _again = false;
        await _readAll();
      } while (_again);
      error = null;
      synced = true;
    } catch (e) {
      error = '$e';
    } finally {
      _busy = false;
      notifyListeners();
    }
  }

  Future<void> _readAll() async {
    while (true) {
      final page = await hub.api.events(threadId, after: lastSeq);
      final events = (page['events'] as List).cast<Map<String, dynamic>>();
      if (events.isEmpty) return;
      await _fetchCopies(events);
      final opened = crypto.openEvents(
        secret: hub.me.secret,
        deviceId: hub.me.id,
        threadId: threadId,
        copies: _copies,
        events: events.map((e) => {'seq': e['seq'], 'keyVersion': e['keyVersion'], 'sealed': e['sealed']}).toList(),
      );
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
      notifyListeners();
      if (page['more'] != true) return;
    }
  }

  /// This device's key copy for each key version on the page, with the sender's signing key from the
  /// trusted device list.
  Future<void> _fetchCopies(List<Map<String, dynamic>> events) async {
    final versions = events.map((e) => e['keyVersion']).whereType<int>().toSet();
    for (final v in versions) {
      if (_copies.containsKey('$v')) continue;
      final copy = await hub.api.threadKey(threadId, hub.me.id, v);
      final sender = hub.devices.where((d) => d.id == copy['senderDeviceId'] && d.state == 'trusted').firstOrNull;
      if (sender?.signingKey == null) {
        throw 'The key for this session was sent by a device this browser does not trust.';
      }
      _copies['$v'] = {
        'lockedKey': copy['lockedKey'] as String,
        'signature': copy['signature'] as String,
        'senderSigningKey': sender!.signingKey!,
      };
    }
  }
}

/// Every session of this account: the server's list, and the recent ones read and opened, so the
/// list can name them and say which are waiting on you.
class Sessions extends ChangeNotifier {
  Sessions(this.api, this.me, this.devices) {
    refresh();
    _timer = Timer.periodic(const Duration(seconds: 5), (_) => refresh());
  }

  /// How many of the most recent sessions are read in the background.
  static const _readAhead = 30;

  final Api api;
  final Me me;
  List<Device> devices;
  List<Map<String, dynamic>> threads = [];
  final Map<String, SessionData> _data = {};
  String? error;
  bool loaded = false;
  Timer? _timer;
  bool _disposed = false;

  /// Called for something worth a notification: a new approval, or a finished turn.
  void Function(String threadId, String title, String body)? onAlert;

  /// The sessions listed when the app opened: what they hold already is not news.
  Set<String>? _atStart;
  final Map<String, ({Set<String> approvals, int turnEnd})> _known = {};

  SessionData data(String id) => _data.putIfAbsent(id, () => SessionData(this, id)..addListener(_changed));

  void _changed() {
    if (_disposed) return;
    _watch();
    notifyListeners();
  }

  /// Compares each read session with what was known of it, and raises what is new.
  void _watch() {
    final atStart = _atStart;
    if (atStart == null) return;
    for (final d in _data.values) {
      if (!d.synced) continue;
      final approvals = {for (final a in d.pendingApprovals) '${a['requestId']}'};
      var turnEnd = -1;
      for (final r in d.rows.reversed) {
        if (r.event?['kind'] == 'turnEnd') {
          turnEnd = r.seq;
          break;
        }
      }
      final before = _known[d.threadId];
      _known[d.threadId] = (approvals: approvals, turnEnd: turnEnd);
      // A session open when the app started: its first reading is the baseline, not news.
      if (before == null && atStart.contains(d.threadId)) continue;
      final title = d.title ?? 'A session';
      for (final a in d.pendingApprovals) {
        if (before?.approvals.contains('${a['requestId']}') ?? false) continue;
        onAlert?.call(d.threadId, 'Waiting for you: $title', 'Asks to use ${a['tool']}');
      }
      if (turnEnd > (before?.turnEnd ?? -1) && approvals.isEmpty) {
        final end = d.rows.lastWhere((r) => r.seq == turnEnd).event;
        if (end?['status'] == 'completed') {
          onAlert?.call(d.threadId, 'Finished: $title', _lastText(d) ?? 'The agent finished its turn.');
        }
      }
    }
  }

  static String? _lastText(SessionData d) {
    for (final r in d.rows.reversed) {
      if (r.event?['kind'] == 'text' && r.event?['text'] is String) {
        final line = (r.event!['text'] as String).trim().split('\n').first;
        return line.length > 140 ? '${line.substring(0, 140)}…' : line;
      }
    }
    return null;
  }

  Future<void> refresh() async {
    try {
      threads = await api.threads();
      error = null;
    } catch (e) {
      error = '$e';
    }
    if (_disposed) return;
    loaded = true;
    _atStart ??= {for (final t in threads) t['threadId'] as String};
    notifyListeners();
    for (final t in threads.take(_readAhead)) {
      final d = data(t['threadId'] as String);
      final last = t['lastSeq'];
      if (last is int && last > d.lastSeq) unawaited(d.sync());
    }
  }

  bool running(Map<String, dynamic> t) => t['status'] == 'running';

  /// Sessions with an approval waiting, newest first.
  List<Map<String, dynamic>> get needsYou =>
      threads.where((t) => _data[t['threadId']]?.pendingApprovals.isNotEmpty ?? false).toList();

  @override
  void dispose() {
    _disposed = true;
    _timer?.cancel();
    super.dispose();
  }
}

/// "3m ago" for an RFC 3339 time.
String ago(Object? when) {
  final t = when is String ? DateTime.tryParse(when) : null;
  if (t == null) return '';
  final d = DateTime.now().difference(t);
  if (d.inSeconds < 45) return 'just now';
  if (d.inMinutes < 60) return '${d.inMinutes}m ago';
  if (d.inHours < 24) return '${d.inHours}h ago';
  if (d.inDays < 7) return '${d.inDays}d ago';
  return '${t.year}-${t.month.toString().padLeft(2, '0')}-${t.day.toString().padLeft(2, '0')}';
}

/// The session list: what needs you first, then everything by latest activity.
class SessionList extends StatelessWidget {
  const SessionList({super.key, required this.hub, required this.selected, required this.onOpen});
  final Sessions hub;
  final String? selected;
  final void Function(String threadId) onOpen;

  @override
  Widget build(BuildContext context) {
    return ListenableBuilder(
      listenable: hub,
      builder: (context, _) {
        final t = Theme.of(context);
        final waiting = hub.needsYou;
        final waitingIds = {for (final w in waiting) w['threadId']};
        final rest = hub.threads.where((x) => !waitingIds.contains(x['threadId'])).toList();
        return ListView(padding: const EdgeInsets.symmetric(vertical: 8), children: [
          if (hub.error != null)
            Padding(padding: const EdgeInsets.all(12), child: Text(hub.error!, style: TextStyle(color: t.colorScheme.error))),
          _heading(context, waiting.isEmpty ? 'Nothing needs you' : 'Needs you'),
          for (final x in waiting) _row(context, x, needsYou: true),
          if (waiting.isEmpty && hub.loaded)
            Padding(
              padding: const EdgeInsets.fromLTRB(16, 0, 16, 8),
              child: Text('All caught up.', style: t.textTheme.bodySmall),
            ),
          _heading(context, 'Sessions'),
          if (hub.loaded && hub.threads.isEmpty)
            const Padding(
              padding: EdgeInsets.symmetric(horizontal: 16),
              child: Text('No sessions yet. Run `nexus claude` on a paired computer and send it a message.'),
            ),
          for (final x in rest) _row(context, x),
        ]);
      },
    );
  }

  Widget _heading(BuildContext context, String text) => Padding(
        padding: const EdgeInsets.fromLTRB(16, 12, 16, 4),
        child: Semantics(header: true, child: Text(text, style: Theme.of(context).textTheme.titleSmall)),
      );

  Widget _row(BuildContext context, Map<String, dynamic> x, {bool needsYou = false}) {
    final t = Theme.of(context);
    final id = x['threadId'] as String;
    final d = hub.data(id);
    final live = hub.running(x);
    final bits = [d.project, x['agent'], ago(x['lastEventAt'] ?? x['updatedAt'])].whereType<String>().where((s) => s.isNotEmpty);
    return ListTile(
      selected: id == selected,
      leading: Icon(
        needsYou ? Icons.pan_tool_alt_outlined : (live ? Icons.circle : Icons.circle_outlined),
        size: needsYou ? 22 : 12,
        color: needsYou ? t.colorScheme.tertiary : (live ? Colors.green : t.colorScheme.outline),
        semanticLabel: needsYou ? 'waiting for you' : (live ? 'running' : 'not running'),
      ),
      title: Text(d.title ?? '${x['agent'] ?? 'Session'} session', maxLines: 1, overflow: TextOverflow.ellipsis),
      subtitle: Text(bits.join(' · '), maxLines: 1, overflow: TextOverflow.ellipsis),
      onTap: () => onOpen(id),
    );
  }
}

/// One session: its conversation, what it is waiting on, and the controls to drive it.
class SessionView extends StatefulWidget {
  const SessionView({super.key, required this.hub, required this.threadId, this.showTitle = true});
  final Sessions hub;
  final String threadId;
  final bool showTitle;

  @override
  State<SessionView> createState() => _SessionViewState();
}

class _SessionViewState extends State<SessionView> {
  late SessionData data;
  LiveStream? live;
  Timer? timer;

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
    _open();
  }

  @override
  void didUpdateWidget(SessionView old) {
    super.didUpdateWidget(old);
    if (old.threadId != widget.threadId) {
      _close();
      control = null;
      lastCommandId = lastCommandState = controlNote = null;
      composer.clear();
      _open();
    }
  }

  void _open() {
    data = widget.hub.data(widget.threadId);
    unawaited(data.sync());
    unawaited(_pollControl());
    // The live stream says when there is more to read; the timer covers the control lease, command
    // states, and a stream that cannot connect.
    final token = widget.hub.api.token;
    if (token != null) {
      live = LiveStream(
        () => widget.hub.api.base.resolve('/v1/threads/${widget.threadId}/stream?after=${data.lastSeq}'),
        token,
        (event, _) {
          if (event == 'thread') unawaited(data.sync());
        },
      )..start();
    }
    timer = Timer.periodic(const Duration(seconds: 3), (_) {
      unawaited(_pollControl());
      unawaited(data.sync());
    });
  }

  void _close() {
    live?.close();
    live = null;
    timer?.cancel();
  }

  @override
  void dispose() {
    _close();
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

  /// Phone control is on, but the computer's lease ran out: it is asleep or offline. A message
  /// can still wait for it (a v2 command, up to 24 hours).
  bool get _asleep {
    final c = control;
    return c != null &&
        c['enabled'] == true &&
        c['runnerDeviceId'] is String &&
        c['expiresAt'] is num &&
        (c['expiresAt'] as num) <= _serverNow();
  }

  Future<void> _pollControl() async {
    final id = widget.threadId;
    try {
      final c = await widget.hub.api.control(id);
      final fetchedAt = DateTime.now().millisecondsSinceEpoch;
      String? state;
      if (lastCommandId != null) {
        final cmd = await widget.hub.api.commandState(id, lastCommandId!);
        state = cmd['state'] as String?;
      }
      if (mounted && id == widget.threadId) {
        setState(() {
          control = c;
          controlFetchedAt = fetchedAt;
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
    final waits = !_controllable && _asleep && action['kind'] == 'send';
    if ((!_controllable && !waits) || c == null) return;
    final runnerId = c['runnerDeviceId'] as String;
    final runner = widget.hub.devices.where((d) => d.id == runnerId && d.state == 'trusted').firstOrNull;
    if (runner == null) {
      setState(() => controlNote = 'The computer running this session is not one of your trusted devices.');
      return;
    }
    try {
      final envelope = crypto.sealCommand(
        secret: widget.hub.me.secret,
        senderId: widget.hub.me.id,
        runnerId: runnerId,
        runnerEncryptionKey: runner.encryptionKey,
        threadId: widget.threadId,
        action: action,
        // A waiting command lives up to 24 hours; a minute less leaves room for clock skew.
        expiresAt: _serverNow() + (waits ? 24 * 60 * 60 * 1000 - 60000 : 60000),
        waits: waits,
      );
      final sent = await widget.hub.api.sendCommand(widget.threadId, envelope);
      setState(() {
        lastCommandId = envelope['id'] as String;
        lastCommandState = (sent['state'] as String?) ?? 'queued';
        controlNote = waits ? 'Waiting for the computer to wake (up to 24 hours).' : null;
        if (action['kind'] == 'send') composer.clear();
      });
    } catch (e) {
      setState(() => controlNote = 'Not sent: $e');
    }
  }

  void _send() {
    final text = composer.text.trim();
    if (text.isNotEmpty) _command({'kind': 'send', 'text': text});
  }

  @override
  Widget build(BuildContext context) {
    return ListenableBuilder(
      listenable: data,
      builder: (context, _) {
        final t = Theme.of(context);
        final items = _items(data.rows);
        final approvals = _controllable ? data.pendingApprovals : const <Map<String, dynamic>>[];
        final title = data.title ?? 'Session';
        return Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
          if (widget.showTitle)
            Padding(
              padding: const EdgeInsets.fromLTRB(16, 12, 16, 4),
              child: Semantics(
                header: true,
                child: Text(data.project == null ? title : '$title · ${data.project}',
                    style: t.textTheme.titleMedium, maxLines: 1, overflow: TextOverflow.ellipsis),
              ),
            ),
          if (data.error != null)
            Container(
              color: t.colorScheme.errorContainer,
              padding: const EdgeInsets.all(12),
              child: Text(data.error!),
            ),
          // Newest at the bottom, and the view stays there as events arrive (a reversed list).
          Expanded(
            child: Center(
              child: ConstrainedBox(
                constraints: const BoxConstraints(maxWidth: 820),
                child: ListView.builder(
                  reverse: true,
                  padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 8),
                  itemCount: items.length + 1,
                  itemBuilder: (context, i) {
                    if (i == items.length) {
                      return Padding(
                        padding: const EdgeInsets.only(bottom: 8),
                        child: Text('End-to-end encrypted. Opened in this browser.', style: t.textTheme.bodySmall),
                      );
                    }
                    return items[items.length - 1 - i];
                  },
                ),
              ),
            ),
          ),
          Center(
            child: ConstrainedBox(
              constraints: const BoxConstraints(maxWidth: 820),
              child: Padding(
                padding: const EdgeInsets.fromLTRB(16, 4, 16, 12),
                child: Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
                  for (final a in approvals) _approvalCard(context, a),
                  _controls(context),
                ]),
              ),
            ),
          ),
        ]);
      },
    );
  }

  /// The rows to draw: a tool call and its result become one row; bookkeeping is left out.
  List<Widget> _items(List<EventRow> rows) {
    final results = <Object?, Map<String, dynamic>>{};
    final toolIds = <Object?>{};
    for (final r in rows) {
      final e = r.event;
      if (e?['kind'] == 'toolResult') results[e!['id']] = e;
      if (e?['kind'] == 'tool') toolIds.add(e!['id']);
    }
    final out = <Widget>[];
    for (final r in rows) {
      final e = r.event;
      if (e?['kind'] == 'toolResult' && toolIds.contains(e!['id'])) continue;
      if (e?['kind'] == 'tool') {
        out.add(_ToolRow(tool: e!, result: results[e['id']]));
        continue;
      }
      out.add(_EventView(seq: r.seq, event: e, error: r.error));
    }
    return out;
  }

  Widget _approvalCard(BuildContext context, Map<String, dynamic> a) {
    final id = '${a['requestId']}';
    void answer(String decision) =>
        _command({'kind': 'approve', 'requestId': id, 'decision': decision, 'message': null, 'answers': null});
    final t = Theme.of(context);
    final detail = a['description'] as String? ?? _summarize(a['input']);
    return Card(
      // Each title, text and control is its own accessibility node (Card merges them by default).
      semanticContainer: false,
      color: t.colorScheme.tertiaryContainer,
      margin: const EdgeInsets.only(bottom: 8),
      child: Padding(
        padding: const EdgeInsets.all(12),
        child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
          Text('The agent asks to use ${a['tool']}', style: t.textTheme.titleSmall),
          if (detail.isNotEmpty)
            Padding(
              padding: const EdgeInsets.only(top: 4),
              child: ReadableText(detail, style: t.textTheme.bodySmall?.copyWith(fontFamily: 'monospace')),
            ),
          const SizedBox(height: 8),
          Wrap(spacing: 8, runSpacing: 8, children: [
            FilledButton(onPressed: () => answer('allow'), child: const Text('Allow')),
            OutlinedButton(onPressed: () => answer('allowSession'), child: const Text('Allow for this session')),
            TextButton(onPressed: () => answer('deny'), child: const Text('Deny')),
          ]),
        ]),
      ),
    );
  }

  Widget _controls(BuildContext context) {
    final t = Theme.of(context).textTheme;
    final asleep = !_controllable && _asleep;
    if (!_controllable && !asleep) {
      return Text(
        control == null
            ? 'Remote control appears here while this session runs on a computer that allows it.'
            : 'The computer running this session is offline, or has phone control turned off.',
        style: t.bodySmall,
      );
    }
    return Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
      Row(crossAxisAlignment: CrossAxisAlignment.end, children: [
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
              maxLines: 8,
              decoration: InputDecoration(
                hintText: asleep ? 'The computer is asleep: the message waits for it' : 'Message the agent',
                border: const OutlineInputBorder(),
              ),
            ),
          ),
        ),
        const SizedBox(width: 8),
        IconButton.filled(tooltip: 'Send', icon: const Icon(Icons.send), onPressed: _send),
        if (!asleep) ...[
          const SizedBox(width: 4),
          IconButton.outlined(tooltip: 'Stop', icon: const Icon(Icons.stop), onPressed: () => _command({'kind': 'stop'})),
        ],
      ]),
      if (lastCommandState != null)
        Padding(padding: const EdgeInsets.only(top: 4), child: Semantics(container: true, liveRegion: true, child: Text('Last command: $lastCommandState', style: t.bodySmall))),
      if (controlNote != null) Padding(padding: const EdgeInsets.only(top: 4), child: Semantics(container: true, liveRegion: true, child: Text(controlNote!))),
    ]);
  }
}

String _summarize(Object? input) {
  if (input is Map) {
    for (final k in ['command', 'file_path', 'pattern', 'url', 'description']) {
      if (input[k] is String) return input[k] as String;
    }
    if (input.isEmpty) return '';
  }
  if (input == null) return '';
  final s = const JsonEncoder.withIndent('  ').convert(input);
  return s.length > 600 ? '${s.substring(0, 600)}…' : s;
}

/// A tool call and its result, in one line until opened.
class _ToolRow extends StatelessWidget {
  const _ToolRow({required this.tool, required this.result});
  final Map<String, dynamic> tool;
  final Map<String, dynamic>? result;

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context);
    final r = result;
    final failed = r?['isError'] == true;
    final summary = _summarize(tool['input']).split('\n').first;
    final input = tool['input'] == null ? '' : const JsonEncoder.withIndent('  ').convert(tool['input']);
    final output = r?['output'] as String? ?? '';
    final mono = t.textTheme.bodySmall?.copyWith(fontFamily: 'monospace');
    return Theme(
      data: t.copyWith(dividerColor: Colors.transparent),
      child: ExpansionTile(
        dense: true,
        tilePadding: const EdgeInsets.symmetric(horizontal: 4),
        childrenPadding: const EdgeInsets.fromLTRB(32, 0, 8, 8),
        expandedCrossAxisAlignment: CrossAxisAlignment.start,
        leading: Icon(
          r == null ? Icons.more_horiz : (failed ? Icons.error_outline : Icons.check),
          size: 18,
          color: failed ? t.colorScheme.error : t.colorScheme.outline,
          semanticLabel: r == null ? 'running' : (failed ? 'failed' : 'done'),
        ),
        title: Text.rich(
          TextSpan(children: [
            TextSpan(text: '${tool['name']}', style: const TextStyle(fontWeight: FontWeight.w600)),
            if (summary.isNotEmpty) TextSpan(text: '  $summary', style: mono?.copyWith(color: t.colorScheme.onSurfaceVariant)),
          ]),
          maxLines: 1,
          overflow: TextOverflow.ellipsis,
          style: t.textTheme.bodyMedium,
        ),
        children: [
          if (input.isNotEmpty) ReadableText(input.length > 4000 ? '${input.substring(0, 4000)}…' : input, style: mono),
          if (output.isNotEmpty) ...[
            const SizedBox(height: 8),
            ReadableText(output.length > 4000 ? '${output.substring(0, 4000)}…' : output,
                style: mono?.copyWith(color: failed ? t.colorScheme.error : null)),
          ],
        ],
      ),
    );
  }
}

/// One event, drawn by kind. Kinds this view does not know show as a small label.
class _EventView extends StatelessWidget {
  const _EventView({required this.seq, required this.event, required this.error});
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
        return Theme(
          data: t.copyWith(dividerColor: Colors.transparent),
          child: ExpansionTile(
            dense: true,
            tilePadding: const EdgeInsets.symmetric(horizontal: 4),
            title: Text('Thinking', style: t.textTheme.bodySmall),
            children: [ReadableText(e['text'] as String? ?? '', style: t.textTheme.bodySmall)],
          ),
        );
      case 'toolResult': // a result whose call is not in view
        final out = e['output'] as String? ?? '';
        return _note(context, '${e['isError'] == true ? '✗' : '✓'} ${out.split('\n').first}', c.outline);
      case 'approval':
        return _note(context, 'Asked to use ${e['tool']}', c.outline);
      case 'approvalResolved':
        return _note(context, 'Approval: ${e['decision']}', c.outline);
      case 'session':
        final bits = [e['model'], e['via'], if (e['resumed'] == true) 'resumed'].whereType<String>().join(' · ');
        return _note(context, 'session started${bits.isEmpty ? '' : ' · $bits'}', c.outline);
      case 'turnEnd':
        final status = e['status'];
        final cost = e['costUsd'];
        if (status == 'completed' && !(cost is num && cost > 0)) return const SizedBox.shrink();
        return _note(context, 'turn $status${cost is num && cost > 0 ? ' · \$${cost.toStringAsFixed(4)}' : ''}', c.outline);
      case 'notice':
        return _note(context, e['text'] as String? ?? 'notice', c.outline);
      case 'error':
        final detail = e['detail'];
        return _note(context, '${e['text'] ?? 'error'}${detail is String && detail.isNotEmpty ? ': $detail' : ''}', c.error);
      case 'turnStart':
      case 'usage':
      case 'read':
        return const SizedBox.shrink();
      default:
        return _note(context, kind, c.outline);
    }
  }

  Widget _bubble(BuildContext context, String text, Color color, Alignment align, {bool markdown = false}) => Align(
        alignment: align,
        child: Container(
          margin: const EdgeInsets.symmetric(vertical: 4),
          padding: const EdgeInsets.all(12),
          constraints: const BoxConstraints(maxWidth: 640),
          decoration: BoxDecoration(color: color, borderRadius: BorderRadius.circular(12)),
          child: markdown ? MarkdownText(text) : ReadableText(text),
        ),
      );

  Widget _note(BuildContext context, String text, Color color) => Padding(
        padding: const EdgeInsets.symmetric(vertical: 4, horizontal: 4),
        child: Text(text, style: Theme.of(context).textTheme.bodySmall?.copyWith(color: color)),
      );
}
