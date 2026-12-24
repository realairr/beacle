import 'dart:convert';
import 'dart:io';

import 'api_client.dart';

const _uploadChunk = 512 << 10;

/// Told how far a transfer is; returns false to stop it.
typedef TransferProgress = bool Function(int done, int total);

/// Copies [path] on a server into the local file [dest]. Returns false when
/// stopped; then, and on an error, no part of the file stays.
Future<bool> downloadFile(ApiClient api, String vpsId, String path, String dest, TransferProgress progress) async {
  final out = File(dest);
  final raf = await out.open(mode: FileMode.write);
  var whole = false;
  try {
    var offset = 0;
    while (true) {
      final c = await api.fsRead(vpsId, path, offset: offset);
      final bytes = base64Decode(c.data);
      await raf.writeFrom(bytes);
      offset += bytes.length;
      if (!progress(offset, c.size)) break;
      if (c.eof || bytes.isEmpty) {
        whole = true;
        break;
      }
    }
  } finally {
    await raf.close();
    if (!whole) await out.delete();
  }
  return whole;
}

/// Copies the local file [f] to [dest] on a server. Returns false when stopped.
Future<bool> uploadFile(ApiClient api, String vpsId, File f, String dest, TransferProgress progress,
    {bool overwrite = false}) async {
  final total = await f.length();
  final raf = await f.open();
  try {
    var offset = 0;
    if (!progress(0, total)) return false;
    while (true) {
      await raf.setPosition(offset);
      final chunk = await raf.read(_uploadChunk);
      final last = offset + chunk.length >= total;
      try {
        final (received, _) =
            await api.fsUpload(vpsId, dest, offset, base64Encode(chunk), finalChunk: last, overwrite: overwrite);
        offset = received;
      } on ApiException catch (e) {
        // A chunk that landed but whose answer got lost: the agent says
        // where it is, so resume there instead of starting over.
        final body = e.body;
        if (e.status == 409 && body is Map && body['received'] is num) {
          offset = (body['received'] as num).toInt();
          continue;
        }
        rethrow;
      }
      if (last) return true;
      if (!progress(offset, total)) return false;
    }
  } finally {
    await raf.close();
  }
}
