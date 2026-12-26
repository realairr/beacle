import 'package:beacle/update/app_updater.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  test('a download must have the listed checksum', () {
    const abc = 'sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad';
    expect(AppUpdater.matchesDigest('abc'.codeUnits, abc), isTrue);
    expect(AppUpdater.matchesDigest('abd'.codeUnits, abc), isFalse);
    expect(AppUpdater.matchesDigest('abc'.codeUnits, ''), isFalse);
  });
}
