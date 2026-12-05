// Starting a session from the browser: choose one of your computers and one of its folders, write
// the first message, and the computer starts the agent there (see computers.dart). Also connecting
// this browser to a computer with the link `nexus devices phone` shows.
import 'package:material_ui/material_ui.dart';
import 'dart:async';

import 'package:flutter/services.dart';

import 'computers.dart';
import 'sessions.dart';

const _setup = 'On the computer, run:\n'
    '  nexus devices folders add ~/code/your-project\n'
    '  nexus devices control on\n'
    '  nexus devices serve';

/// Resolves to the new session's thread id when one started.
class NewSessionPage extends StatefulWidget {
  const NewSessionPage({super.key, required this.hub});
  final Sessions hub;

  @override
  State<NewSessionPage> createState() => _NewSessionPageState();
}

class _NewSessionPageState extends State<NewSessionPage> {
  late final Computers computers = Computers(widget.hub.api, widget.hub.me, widget.hub.devices);
  final message = TextEditingController();
  final focus = FocusNode();
  List<Computer>? listed;
  Computer? computer;
  List<Project>? projects;
  Project? project;
  String? error;
  String? projectsError;
  bool starting = false;
  Timer? _poll;

  @override
  void initState() {
    super.initState();
    _load();
    // Until a computer is ready, look again now and then: one may start serving meanwhile.
    _poll = Timer.periodic(const Duration(seconds: 5), (_) {
      if (!(listed?.any((c) => c.ready) ?? false)) _load();
    });
  }

  @override
  void dispose() {
    _poll?.cancel();
    message.dispose();
    focus.dispose();
    super.dispose();
  }

  Future<void> _load() async {
    setState(() => error = null);
    try {
      final found = await computers.list();
      if (!mounted) return;
      final ready = found.where((c) => c.ready).toList();
      setState(() {
        listed = found;
        if (computer == null || !ready.any((c) => c.id == computer!.id)) {
          computer = ready.length == 1 ? ready.first : null;
          projects = null;
          project = null;
        }
      });
      if (computer != null && projects == null) _loadProjects();
    } catch (e) {
      if (mounted) setState(() => error = '$e');
    }
  }

  Future<void> _loadProjects() async {
    final c = computer;
    if (c == null) return;
    setState(() {
      projects = null;
      project = null;
      projectsError = null;
    });
    try {
      final found = await computers.projects(c);
      if (!mounted || computer?.id != c.id) return;
      setState(() {
        projects = found;
        project = found.length == 1 ? found.first : null;
      });
    } catch (e) {
      if (mounted && computer?.id == c.id) setState(() => projectsError = '$e');
    }
  }

  bool get _canStart => !starting && computer != null && project != null && message.text.trim().isNotEmpty;

  Future<void> _start() async {
    if (!_canStart) return;
    setState(() {
      starting = true;
      error = null;
    });
    try {
      final thread = await computers.start(computer!, project!, message.text);
      widget.hub.refresh();
      if (mounted) Navigator.of(context).pop(thread);
    } catch (e) {
      if (mounted) setState(() => error = '$e');
    } finally {
      if (mounted) setState(() => starting = false);
    }
  }

  Future<void> _connect() async {
    final connected = await Navigator.of(context).push<bool>(
      MaterialPageRoute(builder: (_) => ConnectComputerPage(computers: computers)),
    );
    if (connected == true) {
      _load();
      if (computer != null) _loadProjects();
    }
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final found = listed;
    return Scaffold(
      appBar: AppBar(
        title: const Text('New session'),
        actions: [
          IconButton(tooltip: 'Refresh computers', icon: const Icon(Icons.refresh), onPressed: _load),
          const SizedBox(width: 8),
        ],
      ),
      body: ListView(padding: const EdgeInsets.all(16), children: [
        if (found == null && error == null) const Center(child: Padding(padding: EdgeInsets.all(24), child: CircularProgressIndicator())),
        if (found != null && found.isEmpty) ...[
          Text('No computers yet', style: theme.textTheme.titleMedium),
          const SizedBox(height: 8),
          const Text('A computer shows here while it runs `nexus devices serve` (or the Nexus desktop app) '
              'and is signed in to this server as you.'),
          const SizedBox(height: 8),
          SelectableText(_setup, style: theme.textTheme.bodyMedium?.copyWith(fontFamily: 'monospace')),
        ],
        if (found != null && found.isNotEmpty) ...[
          Text('Computer', style: theme.textTheme.titleSmall),
          RadioGroup<String>(
            groupValue: computer?.id,
            onChanged: (id) {
              setState(() => computer = found.firstWhere((c) => c.id == id));
              _loadProjects();
            },
            child: Column(children: [
              for (final c in found)
                RadioListTile<String>(
                  value: c.id,
                  enabled: c.ready,
                  title: Text(c.name),
                  subtitle: Text(c.ready ? 'Online' : 'Offline, or phone control is off'),
                ),
            ]),
          ),
        ],
        if (computer != null) ...[
          const SizedBox(height: 12),
          Text('Folder', style: theme.textTheme.titleSmall),
          if (projects == null && projectsError == null)
            const Padding(padding: EdgeInsets.all(12), child: LinearProgressIndicator()),
          if (projectsError != null) ...[
            Padding(
              padding: const EdgeInsets.symmetric(vertical: 8),
              child: Text(projectsError!, style: TextStyle(color: theme.colorScheme.error)),
            ),
            const Text('If the computer answers only devices connected to it, connect this browser first.'),
            const SizedBox(height: 8),
            Wrap(spacing: 8, children: [
              FilledButton.tonal(onPressed: _connect, child: const Text('Connect this browser')),
              TextButton(onPressed: _loadProjects, child: const Text('Try again')),
            ]),
          ],
          if (projects != null && projects!.isEmpty) ...[
            const Text('This computer offers no folders yet. On it, run:'),
            SelectableText('  nexus devices folders add ~/code/your-project',
                style: theme.textTheme.bodyMedium?.copyWith(fontFamily: 'monospace')),
          ],
          if (projects != null && projects!.isNotEmpty)
            RadioGroup<String>(
              groupValue: project?.id,
              onChanged: (id) => setState(() => project = projects!.firstWhere((p) => p.id == id)),
              child: Column(children: [
                for (final p in projects!)
                  RadioListTile<String>(
                    value: p.id,
                    title: Text(p.name),
                    subtitle: Text([p.location, '${p.settings['agent']}'].where((s) => s.isNotEmpty).join(' · ')),
                  ),
              ]),
            ),
        ],
        if (project != null) ...[
          const SizedBox(height: 12),
          CallbackShortcuts(
            bindings: {const SingleActivator(LogicalKeyboardKey.enter, control: true): _start, const SingleActivator(LogicalKeyboardKey.enter, meta: true): _start},
            child: TextField(
              controller: message,
              focusNode: focus,
              autofocus: true,
              minLines: 3,
              maxLines: 12,
              onChanged: (_) => setState(() {}),
              decoration: const InputDecoration(
                labelText: 'First message',
                hintText: 'What should the agent do?',
                helperText: 'Ctrl+Enter (Cmd+Enter on a Mac) starts it',
                border: OutlineInputBorder(),
              ),
            ),
          ),
          const SizedBox(height: 12),
          Align(
            alignment: Alignment.centerRight,
            child: FilledButton.icon(
              onPressed: _canStart ? _start : null,
              icon: starting
                  ? const SizedBox(width: 16, height: 16, child: CircularProgressIndicator(strokeWidth: 2))
                  : const Icon(Icons.play_arrow),
              label: const Text('Start session'),
            ),
          ),
        ],
        if (error != null)
          Padding(
            padding: const EdgeInsets.only(top: 12),
            child: Text(error!, style: TextStyle(color: theme.colorScheme.error)),
          ),
        const SizedBox(height: 24),
        const Divider(),
        ListTile(
          contentPadding: EdgeInsets.zero,
          leading: const Icon(Icons.link),
          title: const Text('Connect this browser to a computer'),
          subtitle: const Text('With the link `nexus devices phone` shows'),
          onTap: _connect,
        ),
      ]),
    );
  }
}

/// Paste the link `nexus devices phone` shows, compare codes, and approve on the computer.
/// Resolves to true once the computer approved.
class ConnectComputerPage extends StatefulWidget {
  const ConnectComputerPage({super.key, required this.computers});
  final Computers computers;

  @override
  State<ConnectComputerPage> createState() => _ConnectComputerPageState();
}

class _ConnectComputerPageState extends State<ConnectComputerPage> {
  final link = TextEditingController();
  Invitation? invitation;
  String? error;
  bool sending = false;
  bool waiting = false;
  bool gone = false;

  @override
  void dispose() {
    gone = true;
    link.dispose();
    super.dispose();
  }

  Future<void> _read() async {
    setState(() => error = null);
    try {
      final i = await widget.computers.readLink(link.text);
      setState(() => invitation = i);
    } catch (e) {
      setState(() => error = '$e');
    }
  }

  Future<void> _send() async {
    final i = invitation!;
    setState(() {
      sending = true;
      error = null;
    });
    try {
      final envelope = await widget.computers.requestConnection(i);
      setState(() => waiting = true);
      final approved = await widget.computers.waitForApproval(i, envelope, cancelled: () => gone);
      if (gone || !mounted) return;
      if (approved) {
        Navigator.of(context).pop(true);
      } else {
        setState(() {
          waiting = false;
          error = 'The computer did not approve this browser before the link expired. Run `nexus devices phone` again.';
        });
      }
    } catch (e) {
      if (mounted) setState(() => error = '$e');
    } finally {
      if (mounted) setState(() => sending = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final i = invitation;
    final code = widget.computers.code;
    return Scaffold(
      appBar: AppBar(title: const Text('Connect a computer')),
      body: ListView(padding: const EdgeInsets.all(16), children: [
        if (i == null) ...[
          const Text('On the computer, run `nexus devices phone`. It shows a QR code and a link. '
              'Copy the link (it starts with xyz.nexus.app://connect) and paste it here.'),
          const SizedBox(height: 12),
          TextField(
            controller: link,
            autofocus: true,
            maxLines: 3,
            decoration: const InputDecoration(labelText: 'Connection link', border: OutlineInputBorder()),
            onSubmitted: (_) => _read(),
          ),
          const SizedBox(height: 12),
          Align(alignment: Alignment.centerRight, child: FilledButton(onPressed: _read, child: const Text('Continue'))),
        ],
        if (i != null && !waiting) ...[
          Text('Connect this browser to ${i.computerName}?', style: theme.textTheme.titleMedium),
          const SizedBox(height: 8),
          const Text('The computer will show a code. Approve there only if it is this browser\'s code:'),
          const SizedBox(height: 8),
          Text(code, style: theme.textTheme.headlineSmall?.copyWith(fontFamily: 'monospace')),
          const SizedBox(height: 16),
          Wrap(spacing: 8, children: [
            FilledButton(onPressed: sending ? null : _send, child: const Text('Connect')),
            TextButton(onPressed: () => Navigator.of(context).pop(false), child: const Text('Cancel')),
          ]),
        ],
        if (waiting) ...[
          Text('Waiting for ${i!.computerName}', style: theme.textTheme.titleMedium),
          const SizedBox(height: 8),
          const Text('On the computer, check that it shows this code, then approve:'),
          const SizedBox(height: 8),
          Text(code, style: theme.textTheme.headlineSmall?.copyWith(fontFamily: 'monospace')),
          const SizedBox(height: 16),
          const LinearProgressIndicator(),
        ],
        if (error != null)
          Padding(
            padding: const EdgeInsets.only(top: 12),
            child: Text(error!, style: TextStyle(color: theme.colorScheme.error)),
          ),
      ]),
    );
  }
}
