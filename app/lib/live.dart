// A thread's live stream (`GET /v1/threads/{id}/stream`, server-sent events). EventSource cannot
// send the Authorization header, so this reads the stream with fetch. It reconnects after a drop
// and stops on close().
import 'dart:async';
import 'dart:convert';
import 'dart:js_interop';

import 'package:web/web.dart' as web;

class LiveStream {
  LiveStream(this.url, this.token, this.onEvent);

  final Uri Function() url; // asked again on each reconnect, so it can start after the latest event
  final String token;
  final void Function(String event, String data) onEvent;

  web.AbortController? _abort;
  bool _closed = false;

  void start() => unawaited(_run());

  void close() {
    _closed = true;
    _abort?.abort();
  }

  Future<void> _run() async {
    var wait = const Duration(seconds: 2);
    while (!_closed) {
      final abort = _abort = web.AbortController();
      try {
        final headers = web.Headers()
          ..append('authorization', 'Bearer $token')
          ..append('accept', 'text/event-stream');
        final res = await web.window
            .fetch(url().toString().toJS, web.RequestInit(headers: headers, signal: abort.signal))
            .toDart;
        final body = res.body;
        if (!res.ok || body == null) throw StateError('HTTP ${res.status}');
        wait = const Duration(seconds: 2);
        final reader = body.getReader() as web.ReadableStreamDefaultReader;
        final text = StringBuffer();
        final bytes = const Utf8Decoder(allowMalformed: true).startChunkedConversion(_Into(text));
        var pending = '';
        while (!_closed) {
          final chunk = await reader.read().toDart;
          if (chunk.done) break;
          bytes.add((chunk.value as JSUint8Array).toDart);
          pending += text.toString().replaceAll('\r\n', '\n');
          text.clear();
          var end = pending.indexOf('\n\n');
          while (end >= 0) {
            _dispatch(pending.substring(0, end));
            pending = pending.substring(end + 2);
            end = pending.indexOf('\n\n');
          }
        }
      } catch (_) {
        // Dropped, refused or aborted: try again below unless closed.
      }
      if (_closed) return;
      await Future.delayed(wait);
      if (wait < const Duration(seconds: 30)) wait *= 2;
    }
  }

  void _dispatch(String block) {
    var event = 'message';
    final data = <String>[];
    for (final line in block.split('\n')) {
      if (line.startsWith(':')) continue; // a comment, such as keep-alive
      final colon = line.indexOf(':');
      final field = colon < 0 ? line : line.substring(0, colon);
      var value = colon < 0 ? '' : line.substring(colon + 1);
      if (value.startsWith(' ')) value = value.substring(1);
      if (field == 'event') event = value;
      if (field == 'data') data.add(value);
    }
    if (data.isNotEmpty) onEvent(event, data.join('\n'));
  }
}

class _Into implements Sink<String> {
  _Into(this.out);
  final StringBuffer out;
  @override
  void add(String data) => out.write(data);
  @override
  void close() {}
}
