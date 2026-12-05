// nectere web: sign in to a nectere server, make this browser a device, and approve other devices.
import 'dart:async';
import 'dart:convert';
import 'dart:js_interop';

import 'package:flutter/semantics.dart';
import 'package:material_ui/material_ui.dart';
import 'package:web/web.dart' as web;

import 'api.dart';
import 'readable.dart';
import 'crypto.dart' as crypto;
import 'account.dart';
import 'alerts.dart';
import 'new_session.dart';
import 'sessions.dart';

/// The hosted build (`--dart-define=NECTERE_HOSTED=true`, on Firebase Hosting) talks to a server the
/// person chooses; the build a server serves talks to that server.
const hosted = bool.fromEnvironment('NECTERE_HOSTED');

/// The commit this build was made from (`--dart-define=NECTERE_COMMIT=...`), shown in the app.
const commit = String.fromEnvironment('NECTERE_COMMIT', defaultValue: 'dev');

Future<void> main() async {
  WidgetsFlutterBinding.ensureInitialized();
  // Build the accessibility tree from the start: screen readers (and the end-to-end tests) see every
  // control by its name instead of an opaque canvas.
  SemanticsBinding.instance.ensureSemantics();
  Saved.server = hosted ? web.window.localStorage.getItem('nectere.server') : null;
  await Saved.load();
  runApp(const NectereApp());
}

/// The server this app talks to: the chosen one (hosted build) or the one that served it.
Uri serverBase() {
  final chosen = Saved.server;
  return chosen != null ? Uri.parse(chosen) : Uri.base.removeFragment().replace(path: '/', query: '');
}

@JS('nectereKeystore.seal')
external JSPromise<JSString> _seal(JSString plain);

@JS('nectereKeystore.open')
external JSPromise<JSString> _open(JSString sealed);

class NectereApp extends StatelessWidget {
  const NectereApp({super.key});

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      title: 'nectere',
      theme: ThemeData(colorSchemeSeed: Colors.teal, useMaterial3: true),
      darkTheme: ThemeData(colorSchemeSeed: Colors.teal, brightness: Brightness.dark, useMaterial3: true),
      home: hosted && Saved.server == null ? const ServerPicker() : const Home(),
    );
  }
}

/// What this browser keeps: its sign-in token and its device key. Browser storage is per origin.
/// The device secret is kept encrypted (web/keystore.js: AES-GCM with a non-extractable key in
/// IndexedDB); this class holds the decrypted copy in memory only.
class Saved {
  /// The chosen server (hosted build only). Each server's sign-in and device key are kept apart.
  static String? server;
  static String get _suffix => server == null ? '' : '@$server';
  static String get _tokenKey => 'nectere.token$_suffix';
  static String get _sealedKey => 'nectere.device.sealed$_suffix';
  static const _legacyKey = 'nectere.device'; // plaintext, before v0.5

  static String? get token => web.window.localStorage.getItem(_tokenKey);
  static set token(String? v) =>
      v == null ? web.window.localStorage.removeItem(_tokenKey) : web.window.localStorage.setItem(_tokenKey, v);

  static ({String id, String secret})? _device;
  static ({String id, String secret})? get device => _device;

  static set device(({String id, String secret})? d) {
    _device = d;
    if (d == null) {
      web.window.localStorage.removeItem(_sealedKey);
      return;
    }
    final plain = jsonEncode({'id': d.id, 'secret': d.secret});
    _seal(plain.toJS).toDart.then(
          (sealed) => web.window.localStorage.setItem(_sealedKey, sealed.toDart),
          onError: (Object e) => web.console.error('nectere: could not save the device key: $e'.toJS),
        );
  }

  /// Reads and decrypts the device key at start; moves a plaintext one (before v0.5) to sealed form.
  static Future<void> load() async {
    final legacy = web.window.localStorage.getItem(_legacyKey);
    final sealed = web.window.localStorage.getItem(_sealedKey);
    try {
      String? plain;
      if (sealed != null) {
        plain = (await _open(sealed.toJS).toDart).toDart;
      } else if (legacy != null) {
        plain = legacy;
        final resealed = (await _seal(legacy.toJS).toDart).toDart;
        web.window.localStorage.setItem(_sealedKey, resealed);
      }
      web.window.localStorage.removeItem(_legacyKey);
      if (plain != null) {
        final m = jsonDecode(plain) as Map<String, dynamic>;
        _device = (id: m['id'] as String, secret: m['secret'] as String);
      }
    } catch (e) {
      // The wrapping key is gone (site data partly cleared): the sealed secret cannot be opened.
      web.console.error('nectere: could not open the saved device key: $e'.toJS);
      _device = null;
    }
  }
}

/// The hosted build's first screen: which nectere server to use.
class ServerPicker extends StatefulWidget {
  const ServerPicker({super.key});

  @override
  State<ServerPicker> createState() => _ServerPickerState();
}

class _ServerPickerState extends State<ServerPicker> {
  final address = TextEditingController();
  String? note;
  bool busy = false;

  Future<void> _connect() async {
    var text = address.text.trim();
    if (!text.contains('://')) text = 'https://$text';
    final uri = Uri.tryParse(text);
    if (uri == null || !(uri.scheme == 'https' || uri.scheme == 'http') || uri.host.isEmpty) {
      setState(() => note = "Enter the server's address, like https://nectere.example.com");
      return;
    }
    final origin = uri.origin;
    setState(() {
      busy = true;
      note = null;
    });
    try {
      final r = await web.window.fetch('$origin/readyz'.toJS).toDart;
      if (!r.ok) throw 'it answered HTTP ${r.status}';
      web.window.localStorage.setItem('nectere.server', origin);
      web.window.location.reload();
    } catch (e) {
      setState(() => note = 'Could not reach $origin. Check the address, and that the server lists this app '
          '(${Uri.base.origin}) in NECTERE_WEB_ORIGINS.');
    } finally {
      if (mounted) setState(() => busy = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).textTheme;
    return Scaffold(
      appBar: AppBar(title: const Text('nectere')),
      body: Center(
        child: ConstrainedBox(
          constraints: const BoxConstraints(maxWidth: 520),
          child: ListView(padding: const EdgeInsets.all(16), shrinkWrap: true, children: [
            Text('Which server?', style: t.headlineSmall),
            const SizedBox(height: 8),
            const Text('This app works with any nectere server. Your sign-in and device keys stay in this browser, '
                'kept separately for each server.'),
            const SizedBox(height: 16),
            TextField(
              controller: address,
              decoration: const InputDecoration(
                labelText: 'Server address',
                hintText: 'https://nectere.example.com or http://localhost:8799',
                border: OutlineInputBorder(),
              ),
              onSubmitted: (_) => _connect(),
            ),
            const SizedBox(height: 12),
            FilledButton(onPressed: busy ? null : _connect, child: const Text('Connect')),
            if (note != null) Padding(padding: const EdgeInsets.only(top: 12), child: Text(note!)),
            const SizedBox(height: 24),
            Text('Build $commit', style: t.bodySmall),
          ]),
        ),
      ),
    );
  }
}

class Home extends StatefulWidget {
  const Home({super.key});

  @override
  State<Home> createState() => _HomeState();
}

class _HomeState extends State<Home> {
  final api = Api(serverBase(), token: Saved.token);
  DeviceLogin? login;
  String? who;
  List<Device> devices = [];
  String? error;
  Timer? timer;
  Map<String, dynamic>? handover; // the opened handover, once this browser is approved
  Sessions? hub; // the sessions, once this browser is trusted
  String? selected; // the session open beside the list (wide layout)
  final changes = ValueNotifier(0); // bumped on every change, so pages pushed from here rebuild too

  @override
  void setState(VoidCallback fn) {
    super.setState(fn);
    changes.value++;
  }

  @override
  void initState() {
    super.initState();
    if (api.token != null) _startRefreshing();
  }

  @override
  void dispose() {
    timer?.cancel();
    hub?.dispose();
    changes.dispose();
    super.dispose();
  }

  void _dropSessions() {
    hub?.dispose();
    hub = null;
    selected = null;
    Alerts.count(0);
  }

  /// A notification was clicked: open its session.
  void _openFromAlert(String id) {
    final h = hub;
    if (h == null || !mounted) return;
    Navigator.of(context).popUntil((r) => r.isFirst);
    if (MediaQuery.sizeOf(context).width < 840) {
      _openSession(context, h, id);
    } else {
      setState(() => selected = id);
    }
  }

  Future<void> _toggleAlerts() async {
    if (Alerts.enabled) {
      Alerts.disable();
    } else if (!await Alerts.enable()) {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          const SnackBar(content: Text('The browser did not allow notifications. Allow them for this site in its settings.')),
        );
      }
    }
    setState(() {});
  }

  void _startRefreshing() {
    _refresh();
    timer?.cancel();
    timer = Timer.periodic(const Duration(seconds: 3), (_) => _refresh());
  }

  Future<void> _guard(Future<void> Function() f) async {
    try {
      await f();
      if (mounted && error != null) setState(() => error = null);
    } on ApiError catch (e) {
      if (e.status == 401) {
        Saved.token = null;
        api.token = null;
        timer?.cancel();
        setState(() => error = 'Signed out: the server no longer knows this sign-in.');
        return;
      }
      setState(() => error = '$e');
    } catch (e) {
      setState(() => error = '$e');
    }
  }

  Future<void> _refresh() => _guard(() async {
        final w = await api.whoami();
        final list = await api.devices();
        setState(() {
          who = (w['email'] ?? w['user_id'] ?? '') as String;
          devices = list;
          final saved = Saved.device;
          if (saved != null && _mine?.state == 'trusted') {
            hub ??= Sessions(api, Me(saved.id, saved.secret), list)
              ..onAlert = ((id, title, body) => Alerts.show(title, body, tag: id, onClick: () => _openFromAlert(id)))
              ..addListener(() => Alerts.count(hub?.needsYou.length ?? 0));
            hub!.devices = list;
          } else {
            _dropSessions();
          }
        });
        _checkHandover();
      });

  // Sign-in: the OAuth device flow, same as the CLIs. The approval page opens in a new tab.
  Future<void> _signIn() => _guard(() async {
        final l = await api.startLogin();
        setState(() => login = l);
        web.window.open(l.verificationUri, '_blank');
        while (mounted && login == l) {
          await Future.delayed(Duration(seconds: l.interval));
          final token = await api.pollLogin(l);
          if (token != null) {
            Saved.token = token;
            api.token = token;
            setState(() => login = null);
            _startRefreshing();
            return;
          }
        }
      });

  void _signOut() {
    timer?.cancel();
    Saved.token = null;
    setState(() {
      api.token = null;
      who = null;
      devices = [];
      _dropSessions();
    });
  }

  Future<void> _pair(String name) => _guard(() async {
        final keys = crypto.generateDevice();
        final d = await api.registerDevice(name, keys.encryptionKey, keys.signingKey);
        Saved.device = (id: d.id, secret: keys.secret);
        await _refresh();
      });

  void _forget() {
    Saved.device = null;
    setState(() {
      handover = null;
      _dropSessions();
    });
  }

  Device? get _mine {
    final saved = Saved.device;
    if (saved == null) return null;
    for (final d in devices) {
      if (d.id == saved.id) return d;
    }
    return null;
  }

  void _checkHandover() {
    final saved = Saved.device;
    final me = _mine;
    if (saved == null || me == null || handover != null) return;
    final sealed = me.raw['handover'] as String?;
    final approverId = me.raw['approvedBy'] as String?;
    if (me.state != 'trusted' || sealed == null || approverId == null) return;
    final approver = devices.where((d) => d.id == approverId).firstOrNull;
    if (approver == null || approver.signingKey == null) return;
    try {
      final h = crypto.openHandover(
        secret: saved.secret,
        deviceId: me.id,
        approverId: approverId,
        sealed: sealed,
        approverEncryptionKey: approver.encryptionKey,
        approverSigningKey: approver.signingKey!,
      );
      setState(() => handover = h);
    } catch (e) {
      setState(() => error = 'Could not open the handover: $e');
    }
  }

  Future<void> _approve(Device target) async {
    final saved = Saved.device!;
    final code = crypto.deviceCode(target.encryptionKey, target.signingKey);
    final myCode = crypto.deviceFromSecret(saved.secret).code;
    final ok = await showDialog<bool>(
      context: context,
      builder: (context) => AlertDialog(
        title: Text('Approve “${target.name}”?'),
        content: Column(mainAxisSize: MainAxisSize.min, crossAxisAlignment: CrossAxisAlignment.start, children: [
          const Text('Only approve if the new device shows this code:'),
          const SizedBox(height: 8),
          _Code(code),
          const SizedBox(height: 16),
          const Text('Then confirm this browser’s code on the new device:'),
          const SizedBox(height: 8),
          _Code(myCode),
        ]),
        actions: [
          TextButton(onPressed: () => Navigator.pop(context, false), child: const Text('Cancel')),
          FilledButton(onPressed: () => Navigator.pop(context, true), child: const Text('Codes match — approve')),
        ],
      ),
    );
    if (ok != true) return;
    await _guard(() async {
      final holders = [
        for (final d in devices.where((d) => d.state == 'trusted'))
          {'id': d.id, 'encryptionKey': d.encryptionKey, 'signingKey': d.signingKey},
      ];
      final out = crypto.approveDevice(
        secret: saved.secret,
        approverId: saved.id,
        deviceId: target.id,
        encryptionKey: target.encryptionKey,
        signingKey: target.signingKey ?? '',
        holders: holders,
      );
      await api.approveDevice(target.id, saved.id, out['signature'] as String, out['handover'] as String);
      await _refresh();
    });
  }

  @override
  Widget build(BuildContext context) {
    final h = hub;
    if (api.token != null && h != null) return _workspace(context, h);
    final signedIn = api.token != null;
    return Scaffold(
      appBar: AppBar(
        title: const Text('nectere'),
        actions: [
          if (who != null) Padding(padding: const EdgeInsets.only(right: 8), child: Center(child: Text(who!))),
          if (signedIn) TextButton(onPressed: _signOut, child: const Text('Sign out')),
        ],
      ),
      body: _page([
        _serverRow(context),
        const SizedBox(height: 12),
        if (error != null) _errorCard(context),
        if (!signedIn)
          _signInCard(context)
        else ...[
          _thisBrowserCard(context),
          _devicesCard(context),
          AccountCard(api: api),
          PeopleCard(api: api),
        ],
      ]),
    );
  }

  Widget _page(List<Widget> children) => Center(
        child: ConstrainedBox(
          constraints: const BoxConstraints(maxWidth: 640),
          child: ListView(padding: const EdgeInsets.all(16), children: children),
        ),
      );

  Widget _serverRow(BuildContext context) => Row(children: [
        Expanded(
          child: Text('Server: ${api.base.origin} · build $commit', style: Theme.of(context).textTheme.bodySmall),
        ),
        if (hosted)
          TextButton(
            onPressed: () {
              web.window.localStorage.removeItem('nectere.server');
              web.window.location.reload();
            },
            child: const Text('Change server'),
          ),
      ]);

  Widget _errorCard(BuildContext context) => Card(
        // Each title, text and control is its own accessibility node (Card merges them by default).
        semanticContainer: false,
        color: Theme.of(context).colorScheme.errorContainer,
        child: Padding(padding: const EdgeInsets.all(12), child: Text(error!)),
      );

  int get _waitingDevices => devices.where((d) => d.state == 'pending').length;

  /// Once this browser is trusted: the sessions, side by side with the open one on a wide screen.
  Widget _workspace(BuildContext context, Sessions h) {
    final waiting = _waitingDevices;
    return Scaffold(
      appBar: AppBar(
        title: const Text('nectere'),
        actions: [
          FilledButton.tonalIcon(
            onPressed: () => _newSession(context, h),
            icon: const Icon(Icons.add),
            label: const Text('New session'),
          ),
          const SizedBox(width: 8),
          if (Alerts.supported)
            IconButton(
              tooltip: Alerts.enabled ? 'Notifications on: turn off' : 'Notify me when a session needs me',
              icon: Icon(Alerts.enabled ? Icons.notifications_active : Icons.notifications_none),
              onPressed: _toggleAlerts,
            ),
          IconButton(tooltip: 'Settings', icon: const Icon(Icons.settings_outlined), onPressed: _openSettings),
          const SizedBox(width: 8),
        ],
      ),
      body: Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
        if (error != null) _errorCard(context),
        if (waiting > 0)
          MaterialBanner(
            leading: const Icon(Icons.devices_other),
            content: Text(waiting == 1 ? 'A new device is waiting for your approval.' : '$waiting new devices are waiting for your approval.'),
            actions: [TextButton(onPressed: _openSettings, child: const Text('Review'))],
          ),
        Expanded(
          child: LayoutBuilder(builder: (context, size) {
            if (size.maxWidth < 840) {
              return SessionList(hub: h, selected: null, onOpen: (id) => _openSession(context, h, id));
            }
            final open = selected;
            return Row(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
              SizedBox(width: 340, child: SessionList(hub: h, selected: open, onOpen: (id) => setState(() => selected = id))),
              const VerticalDivider(width: 1),
              Expanded(
                child: open == null
                    ? Center(child: Text('Choose a session to read and drive it.', style: Theme.of(context).textTheme.bodyMedium))
                    : SessionView(hub: h, threadId: open),
              ),
            ]);
          }),
        ),
      ]),
    );
  }

  /// Starts a session on one of your computers, then opens it.
  Future<void> _newSession(BuildContext context, Sessions h) async {
    final narrow = MediaQuery.sizeOf(context).width < 840;
    final thread = await Navigator.of(context).push<String>(MaterialPageRoute(builder: (_) => NewSessionPage(hub: h)));
    if (thread == null || !mounted) return;
    if (narrow) {
      _openSession(this.context, h, thread);
    } else {
      setState(() => selected = thread);
    }
  }

  /// A narrow screen: the session on its own page.
  void _openSession(BuildContext context, Sessions h, String id) {
    final data = h.data(id);
    Navigator.of(context).push(MaterialPageRoute(
      builder: (_) => Scaffold(
        appBar: AppBar(
          title: ListenableBuilder(
            listenable: data,
            builder: (context, _) => Text(
              [data.title ?? 'Session', data.project].whereType<String>().join(' · '),
              maxLines: 1,
              overflow: TextOverflow.ellipsis,
            ),
          ),
        ),
        body: SessionView(hub: h, threadId: id, showTitle: false),
      ),
    ));
  }

  void _openSettings() {
    Navigator.of(context).push(MaterialPageRoute(
      builder: (_) => ValueListenableBuilder(
        valueListenable: changes,
        builder: (context, _, _) => Scaffold(
          appBar: AppBar(
            title: const Text('Settings'),
            actions: [
              if (who != null) Padding(padding: const EdgeInsets.only(right: 8), child: Center(child: Text(who!))),
              TextButton(
                onPressed: () {
                  Navigator.of(context).pop();
                  _signOut();
                },
                child: const Text('Sign out'),
              ),
            ],
          ),
          body: _page([
            _serverRow(context),
            const SizedBox(height: 12),
            if (error != null) _errorCard(context),
            _devicesCard(context),
            _thisBrowserCard(context),
            AccountCard(api: api),
            PeopleCard(api: api),
          ]),
        ),
      ),
    ));
  }

  Widget _signInCard(BuildContext context) {
    final l = login;
    return Card(
      // Each title, text and control is its own accessibility node (Card merges them by default).
      semanticContainer: false,
      
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
          Text('Sign in', style: Theme.of(context).textTheme.titleLarge),
          const SizedBox(height: 8),
          if (l == null) ...[
            const Text('Signs in with the same device flow the CLIs use. An approval page opens in a new tab.'),
            const SizedBox(height: 12),
            FilledButton(onPressed: _signIn, child: const Text('Sign in')),
          ] else ...[
            const Text('Approve this sign-in in the tab that opened, with code:'),
            const SizedBox(height: 8),
            _Code(l.userCode),
            const SizedBox(height: 8),
            TextButton(
              onPressed: () => web.window.open(l.verificationUri, '_blank'),
              child: const Text('Open the approval page again'),
            ),
            const LinearProgressIndicator(),
          ],
        ]),
      ),
    );
  }

  Widget _thisBrowserCard(BuildContext context) {
    final saved = Saved.device;
    final me = _mine;
    final t = Theme.of(context).textTheme;
    final List<Widget> body;
    if (saved == null) {
      final name = TextEditingController(text: 'Web browser');
      body = [
        const Text('This browser is not a device yet. Pair it to hold keys and approve other devices.'),
        const SizedBox(height: 8),
        TextField(controller: name, decoration: const InputDecoration(labelText: 'Device name')),
        const SizedBox(height: 12),
        FilledButton(onPressed: () => _pair(name.text.trim().isEmpty ? 'Web browser' : name.text.trim()), child: const Text('Pair this browser')),
      ];
    } else if (me == null) {
      body = [
        Text('This browser was device ${saved.id}, which the server no longer lists (it may have restarted).'),
        const SizedBox(height: 12),
        OutlinedButton(onPressed: _forget, child: const Text('Forget it and pair again')),
      ];
    } else {
      final code = crypto.deviceFromSecret(saved.secret).code;
      final h = handover;
      final approver = devices.where((d) => d.id == me.raw['approvedBy']).firstOrNull;
      body = [
        Row(children: [Expanded(child: Text(me.name, style: t.titleMedium)), _StateChip(me.state)]),
        Text(me.id, style: t.bodySmall),
        const SizedBox(height: 8),
        const Text('This browser’s code:'),
        _Code(code),
        if (me.state == 'pending') ...[
          const SizedBox(height: 8),
          const Text('Waiting for a trusted device to approve this browser. Check that it shows the code above.'),
        ],
        if (h != null) ...[
          const SizedBox(height: 12),
          Text(
            h['signedByApprover'] == true
                ? 'Approved by ${approver?.name ?? me.raw['approvedBy']}. Confirm it shows this code:'
                : 'Warning: the handover was not signed by the approving device.',
          ),
          _Code(h['approverCode'] as String),
        ],
      ];
    }
    return Card(
      // Each title, text and control is its own accessibility node (Card merges them by default).
      semanticContainer: false,
      
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
          Text('This browser', style: t.titleLarge),
          const SizedBox(height: 8),
          ...body,
        ]),
      ),
    );
  }

  Widget _devicesCard(BuildContext context) {
    final mine = _mine;
    final canApprove = mine?.state == 'trusted';
    return Card(
      // Each title, text and control is its own accessibility node (Card merges them by default).
      semanticContainer: false,
      
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
          Row(children: [
            Expanded(child: Text('Devices', style: Theme.of(context).textTheme.titleLarge)),
            IconButton(onPressed: _refresh, icon: const Icon(Icons.refresh), tooltip: 'Refresh'),
          ]),
          if (devices.isEmpty) const Text('No devices yet. The first device to pair is trusted automatically.'),
          for (final d in devices)
            ListTile(
              contentPadding: EdgeInsets.zero,
              title: Text(d.id == mine?.id ? '${d.name} (this browser)' : d.name),
              subtitle: Text('${crypto.deviceCode(d.encryptionKey, d.signingKey)}\n${d.id}'),
              isThreeLine: true,
              trailing: d.state == 'pending' && canApprove && d.id != mine?.id
                  ? FilledButton(onPressed: () => _approve(d), child: const Text('Approve'))
                  : _StateChip(d.state),
            ),
        ]),
      ),
    );
  }
}

class _Code extends StatelessWidget {
  const _Code(this.code);
  final String code;

  @override
  Widget build(BuildContext context) => ReadableText(
        code,
        style: Theme.of(context).textTheme.headlineSmall?.copyWith(fontFamily: 'monospace', letterSpacing: 2),
      );
}

class _StateChip extends StatelessWidget {
  const _StateChip(this.state);
  final String state;

  @override
  Widget build(BuildContext context) {
    final c = Theme.of(context).colorScheme;
    final color = switch (state) { 'trusted' => c.primaryContainer, 'pending' => c.tertiaryContainer, _ => c.errorContainer };
    return Chip(label: Text(state), backgroundColor: color, visualDensity: VisualDensity.compact);
  }
}
