// Your account (passkeys) and, for the server's owner, the people on it (invites, removal).
import 'dart:convert';
import 'dart:js_interop';

import 'package:material_ui/material_ui.dart';
import 'package:flutter/services.dart';

import 'api.dart';
import 'readable.dart';

@JS('nectereWebAuthn.supported')
external JSBoolean _passkeysSupported();

@JS('nectereWebAuthn.create')
external JSPromise<JSString> _createPasskey(JSString optionsJson);

class AccountCard extends StatefulWidget {
  const AccountCard({super.key, required this.api});
  final Api api;

  @override
  State<AccountCard> createState() => _AccountCardState();
}

class _AccountCardState extends State<AccountCard> {
  List<Map<String, dynamic>> passkeys = [];
  String? note;
  bool busy = false;

  @override
  void initState() {
    super.initState();
    _load();
  }

  Future<void> _load() async {
    try {
      final p = await widget.api.passkeys();
      if (mounted) setState(() => passkeys = p);
    } catch (e) {
      if (mounted) setState(() => note = '$e');
    }
  }

  Future<void> _add() async {
    setState(() {
      busy = true;
      note = null;
    });
    try {
      final begin = await widget.api.passkeyBegin();
      final cred = (await _createPasskey(jsonEncode(begin['publicKey']).toJS).toDart).toDart;
      await widget.api.passkeyFinish(begin['challengeId'] as String, 'Passkey ${passkeys.length + 1}',
          jsonDecode(cred) as Map<String, dynamic>);
      setState(() => note = 'Passkey added. Next time, choose “Sign in with a passkey” on the approval page.');
      await _load();
    } catch (e) {
      setState(() => note = 'Could not add a passkey: $e');
    } finally {
      if (mounted) setState(() => busy = false);
    }
  }

  Future<void> _remove(String id) async {
    try {
      await widget.api.removePasskey(id);
      await _load();
    } catch (e) {
      setState(() => note = '$e');
    }
  }

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).textTheme;
    // A passkey belongs to the server's site: a browser makes one only on that site's own pages.
    final sameSite = widget.api.base.origin == Uri.base.origin;
    final supported = _passkeysSupported().toDart && sameSite;
    return Card(
      // Each title, text and control is its own accessibility node (Card merges them by default).
      semanticContainer: false,
      
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
          Text('Your account', style: t.titleLarge),
          const SizedBox(height: 8),
          Text('Passkeys sign you in on the approval page without a password.', style: t.bodyMedium),
          for (final p in passkeys)
            ListTile(
              contentPadding: EdgeInsets.zero,
              leading: const Icon(Icons.key),
              title: Text('${p['name']}'),
              subtitle: Text('added ${p['createdAt']}'),
              trailing: IconButton(
                tooltip: 'Remove',
                icon: const Icon(Icons.delete_outline),
                onPressed: () => _remove(p['id'] as String),
              ),
            ),
          const SizedBox(height: 8),
          if (supported)
            FilledButton.tonalIcon(
              onPressed: busy ? null : _add,
              icon: const Icon(Icons.add),
              label: const Text('Add a passkey'),
            )
          else
            Text(
              sameSite
                  ? 'This browser cannot make passkeys.'
                  : "Add passkeys from the web app on your server's own address (${widget.api.base.origin}).",
              style: t.bodySmall,
            ),
          if (note != null) Padding(padding: const EdgeInsets.only(top: 8), child: Text(note!)),
        ]),
      ),
    );
  }
}

/// The owner's view of everyone on the server. Hidden for everyone else.
class PeopleCard extends StatefulWidget {
  const PeopleCard({super.key, required this.api});
  final Api api;

  @override
  State<PeopleCard> createState() => _PeopleCardState();
}

class _PeopleCardState extends State<PeopleCard> {
  List<Map<String, dynamic>>? accounts; // null until loaded, or for a non-owner
  String? invite;
  String? note;

  @override
  void initState() {
    super.initState();
    _load();
  }

  Future<void> _load() async {
    try {
      final a = await widget.api.accounts();
      if (mounted) setState(() => accounts = a);
    } on ApiError catch (e) {
      if (e.status != 403 && mounted) setState(() => note = '$e');
    }
  }

  Future<void> _invite() async {
    try {
      final i = await widget.api.createInvite();
      setState(() => invite = i['url'] as String);
    } catch (e) {
      setState(() => note = '$e');
    }
  }

  Future<void> _remove(Map<String, dynamic> a) async {
    final ok = await showDialog<bool>(
      context: context,
      builder: (context) => AlertDialog(
        title: Text('Remove ${a['login']}?'),
        content: const Text('Their devices, synced sessions and sign-ins are deleted from this server. This cannot be undone.'),
        actions: [
          TextButton(onPressed: () => Navigator.pop(context, false), child: const Text('Cancel')),
          FilledButton(onPressed: () => Navigator.pop(context, true), child: const Text('Remove')),
        ],
      ),
    );
    if (ok != true) return;
    try {
      await widget.api.removeAccount(a['id'] as String);
      await _load();
    } catch (e) {
      setState(() => note = '$e');
    }
  }

  @override
  Widget build(BuildContext context) {
    final list = accounts;
    if (list == null) return const SizedBox.shrink();
    final t = Theme.of(context).textTheme;
    return Card(
      // Each title, text and control is its own accessibility node (Card merges them by default).
      semanticContainer: false,
      
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
          Text('People on this server', style: t.titleLarge),
          for (final a in list)
            ListTile(
              contentPadding: EdgeInsets.zero,
              leading: Icon(a['role'] == 'owner' ? Icons.shield_outlined : Icons.person_outline),
              title: Text('${a['name']} (${a['login']})'),
              subtitle: Text(a['role'] == 'owner' ? 'owner' : 'member since ${a['createdAt']}'),
              trailing: a['role'] == 'owner'
                  ? null
                  : IconButton(tooltip: 'Remove', icon: const Icon(Icons.person_remove_outlined), onPressed: () => _remove(a)),
            ),
          const SizedBox(height: 8),
          FilledButton.tonalIcon(onPressed: _invite, icon: const Icon(Icons.link), label: const Text('Create invite link')),
          if (invite != null) ...[
            const SizedBox(height: 8),
            const Text('Send this link to the person you are inviting. It works once, for 7 days:'),
            Row(children: [
              Expanded(child: ReadableText(invite!, style: t.bodySmall?.copyWith(fontFamily: 'monospace'))),
              IconButton(
                tooltip: 'Copy',
                icon: const Icon(Icons.copy),
                onPressed: () => Clipboard.setData(ClipboardData(text: invite!)),
              ),
            ]),
          ],
          if (note != null) Padding(padding: const EdgeInsets.only(top: 8), child: Text(note!)),
        ]),
      ),
    );
  }
}
