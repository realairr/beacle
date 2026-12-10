import 'dart:ffi';
import 'dart:io';

import 'package:ffi/ffi.dart';

import 'paths.dart';
import 'window_control.dart';

/// One main panel per machine.
///
/// A second launch used to open a second window beside the first — typically
/// the tray-hidden instance plus a fresh click on the icon — and each panel
/// carries its own backend watchdog, so two of them fought over (and kept
/// restarting) the same backend. The guard is an OS-held exclusive lock on
/// `panel.lock` in the config dir: the kernel drops it when the process
/// dies, however it dies, so there is no stale lock to recover from.
///
/// Tool windows (`--tool=ssh/files`) are separate processes by design and
/// never take this lock. A duplicate main launch focuses the running
/// window instead (tray included) and exits.
class SingleInstance {
  SingleInstance._();

  // Held for the process lifetime — never read, never closed. Dropping the
  // reference would let the GC close it and release the lock.
  // ignore: unused_field
  static RandomAccessFile? _lock;

  // Windows handle behind the same guard; see [_acquireWindows].
  // ignore: unused_field
  static int _handle = 0;

  static String get _lockPath =>
      '${BeaclePaths.configDir}${Platform.pathSeparator}panel.lock';
  static String get _pidPath =>
      '${BeaclePaths.configDir}${Platform.pathSeparator}panel.pid';

  /// True when this process now owns the panel slot. False when another
  /// panel already does — the caller must exit without starting anything.
  /// Fails open on lock errors (read-only config dir): refusing to start
  /// would brick the panel, and the backend's own data-dir lock still
  /// prevents two backends sharing one store.
  static bool acquire() {
    try {
      Directory(BeaclePaths.configDir).createSync(recursive: true);
    } catch (_) {
      return true;
    }
    return Platform.isWindows ? _acquireWindows() : _acquireDart();
  }

  static bool _acquireDart() {
    RandomAccessFile raf;
    try {
      // Append merely creates the file if missing; the lock file itself is
      // never written to (see the pid note below).
      raf = File(_lockPath).openSync(mode: FileMode.append);
    } catch (_) {
      return true;
    }
    try {
      raf.lockSync(FileLock.exclusive);
    } catch (_) {
      raf.closeSync();
      return _duplicate();
    }
    _lock = raf;
    _writePid();
    return true;
  }

  /// Windows path: LockFileEx through kernel32 directly.
  ///
  /// dart:io's FileLock looks sufficient and passes against a standalone
  /// Dart holder, but in the Flutter engine the first panel's lock turned
  /// out not to exclude a second panel (both reported "locked", verified
  /// with a portable build). The backend's Go LockFileEx guard works, so
  /// the panel uses the same primitive instead of debugging the VM's.
  static bool _acquireWindows() {
    final handle = _Win32FileLock.tryLock(_lockPath);
    if (handle == 0) return true; // could not open/create: fail open
    if (handle < 0) return _duplicate();
    _handle = handle;
    _writePid();
    return true;
  }

  /// Another panel owns the slot: bring its window forward, then let the
  /// caller exit before anything else starts.
  static bool _duplicate() {
    final other = _readPid();
    if (other != null && other != pid) {
      WindowControl.focusProcess(other);
    }
    return false;
  }

  /// The pid goes in a separate file, written only after the lock is ours:
  /// a contender must be able to read it while the owner lives, and locked
  /// ranges refuse reads from other handles on Windows.
  static void _writePid() {
    try {
      File(_pidPath).writeAsStringSync('$pid\n');
    } catch (_) {}
  }

  static int? _readPid() {
    try {
      final first = File(_pidPath).readAsStringSync().split('\n').first.trim();
      final value = int.tryParse(first);
      return (value == null || value <= 0) ? null : value;
    } catch (_) {
      return null;
    }
  }
}

// --- Windows file locking (kernel32) -----------------------------------------

final class _Overlapped extends Struct {
  @UintPtr()
  external int internal;
  @UintPtr()
  external int internalHigh;
  @Uint32()
  external int offset;
  @Uint32()
  external int offsetHigh;
  @UintPtr()
  external int event;
}

class _Win32FileLock {
  static final _kernel32 = DynamicLibrary.open('kernel32.dll');

  static final _createFile = _kernel32.lookupFunction<
      IntPtr Function(Pointer<Utf16>, Uint32, Uint32, Pointer, Uint32, Uint32, IntPtr),
      int Function(Pointer<Utf16>, int, int, Pointer, int, int, int)>('CreateFileW');
  static final _lockFileEx = _kernel32.lookupFunction<
      Int32 Function(IntPtr, Uint32, Uint32, Uint32, Uint32, Pointer),
      int Function(int, int, int, int, int, Pointer)>('LockFileEx');
  static final _closeHandle =
      _kernel32.lookupFunction<Int32 Function(IntPtr), int Function(int)>('CloseHandle');

  static const _genericReadWrite = 0xC0000000;
  static const _openAlways = 4;
  static const _fileAttributeNormal = 0x80;
  static const _lockExclusiveFailImmediately = 0x00000001 | 0x00000002;

  /// Handle when the lock is ours, -1 when another process holds it, 0 when
  /// the file could not be opened at all (caller fails open).
  static int tryLock(String path) {
    final name = path.toNativeUtf16();
    final overlapped = calloc<_Overlapped>();
    try {
      final handle = _createFile(
        name,
        _genericReadWrite,
        0x00000001 | 0x00000002, // FILE_SHARE_READ | FILE_SHARE_WRITE
        nullptr,
        _openAlways,
        _fileAttributeNormal,
        0,
      );
      if (handle == -1) return 0; // INVALID_HANDLE_VALUE
      final locked = _lockFileEx(
        handle,
        _lockExclusiveFailImmediately,
        0,
        1, // lock the first byte; the file's contents are irrelevant
        0,
        overlapped.cast<Pointer>(),
      );
      if (locked == 0) {
        _closeHandle(handle);
        return -1;
      }
      return handle;
    } catch (_) {
      return 0;
    } finally {
      calloc.free(name);
      calloc.free(overlapped);
    }
  }
}
