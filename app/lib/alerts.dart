// Browser notifications while the app is open in a background tab: a session waiting on an
// approval, or an agent that finished its turn. The tab's title also counts the sessions waiting.
// No push service: nothing is sent while the app is closed.
import 'dart:js_interop';
import 'dart:js_interop_unsafe';

import 'package:web/web.dart' as web;

class Alerts {
  static const _key = 'nectere.notify';

  static bool get supported => globalContext.has('Notification');

  static bool get _granted => supported && web.Notification.permission == 'granted';

  /// Whether the person turned notifications on here (and the browser allows them).
  static bool get enabled => _granted && web.window.localStorage.getItem(_key) == '1';

  /// Asks the browser for permission (call from a click). True when notifications are on.
  static Future<bool> enable() async {
    if (!supported) return false;
    final answer = (await web.Notification.requestPermission().toDart).toDart;
    if (answer != 'granted') return false;
    web.window.localStorage.setItem(_key, '1');
    return true;
  }

  static void disable() => web.window.localStorage.removeItem(_key);

  /// Shows a notification when the tab is in the background. [tag] replaces an earlier one with
  /// the same tag rather than stacking.
  static void show(String title, String body, {required String tag, required void Function() onClick}) {
    if (!enabled || !web.document.hidden) return;
    final n = web.Notification(title, web.NotificationOptions(body: body, tag: tag));
    n.onclick = ((web.Event _) {
      web.window.focus();
      n.close();
      onClick();
    }).toJS;
  }

  /// "(2) nectere" while two sessions are waiting on you.
  static void count(int waiting) {
    final title = waiting > 0 ? '($waiting) nectere' : 'nectere';
    if (web.document.title != title) web.document.title = title;
  }
}
