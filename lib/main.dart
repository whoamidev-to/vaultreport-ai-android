import 'dart:convert';
import 'dart:math';
import 'dart:ui';

import 'package:cryptography/cryptography.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'package:local_auth/local_auth.dart';

const _navy = Color(0xFF0F172A);
const _indigo = Color(0xFF4F46E5);
const _emerald = Color(0xFF10B981);
const _filesChannel = MethodChannel('com.whoamidev.vaultreportai/files');

void main() {
  WidgetsFlutterBinding.ensureInitialized();
  runApp(VaultReportApp(store: VaultStore()));
}

class VaultStore extends ChangeNotifier {
  static const _secure = FlutterSecureStorage();
  static const _pinIterations = 210000;
  final _cipher = AesGcm.with256bits();
  final _pinKdf = Pbkdf2(
    macAlgorithm: Hmac.sha256(),
    iterations: _pinIterations,
    bits: 256,
  );

  Map<String, dynamic> _data = _emptyData();
  List<int>? _keyBytes;
  bool ready = false;
  bool hasPin = false;
  bool isUnlocked = false;
  bool biometricEnabled = true;
  String? authMessage;

  static Map<String, dynamic> _emptyData() => {
        'darkMode': false,
        'profile': {
          'name': '',
          'studentNumber': '',
          'institution': '',
          'company': '',
          'supervisor': '',
          'startDate': '',
          'endDate': '',
          'progress': 0,
        },
        'journals': <Map<String, dynamic>>[],
        'notes': <Map<String, dynamic>>[],
        'folders': <String>['Identitas', 'Sertifikat', 'Dokumentasi', 'Backup'],
        'report': '',
        'journalFormat': 'Tabel Logbook PKL',
      };

  bool get darkMode => _data['darkMode'] == true;
  Map<String, dynamic> get profile =>
      Map<String, dynamic>.from(_data['profile'] as Map? ?? {});
  List<Map<String, dynamic>> get journals =>
      _mapList(_data['journals']);
  List<Map<String, dynamic>> get notes => _mapList(_data['notes']);
  List<String> get folders =>
      List<String>.from(_data['folders'] as List? ?? const <String>[]);
  String get report => _data['report'] as String? ?? '';
  String get journalFormat => _data['journalFormat'] as String? ?? '';

  static List<Map<String, dynamic>> _mapList(dynamic value) {
    if (value is! List) return <Map<String, dynamic>>[];
    return value
        .whereType<Map>()
        .map((item) => Map<String, dynamic>.from(item))
        .toList();
  }

  Future<void> initialize() async {
    final salt = await _secure.read(key: 'vault.pin.salt');
    final hash = await _secure.read(key: 'vault.pin.hash');
    hasPin = salt != null && hash != null;
    biometricEnabled =
        (await _secure.read(key: 'vault.biometric')) != 'false';
    ready = true;
    notifyListeners();
  }

  Future<List<int>> _derivePin(String pin, List<int> salt) async {
    final key = await _pinKdf.deriveKey(
      secretKey: SecretKey(utf8.encode(pin)),
      nonce: salt,
    );
    return key.extractBytes();
  }

  bool _constantTimeEquals(List<int> first, List<int> second) {
    if (first.length != second.length) return false;
    var difference = 0;
    for (var index = 0; index < first.length; index++) {
      difference |= first[index] ^ second[index];
    }
    return difference == 0;
  }

  Future<void> setupPin(String pin) async {
    if (!RegExp(r'^\d{6}$').hasMatch(pin)) {
      throw const FormatException('PIN harus terdiri dari 6 digit.');
    }
    final random = Random.secure();
    final salt = List<int>.generate(16, (_) => random.nextInt(256));
    final pinHash = await _derivePin(pin, salt);
    final key = List<int>.generate(32, (_) => random.nextInt(256));
    await _secure.write(key: 'vault.pin.salt', value: base64Encode(salt));
    await _secure.write(key: 'vault.pin.hash', value: base64Encode(pinHash));
    await _secure.write(key: 'vault.data.key', value: base64Encode(key));
    await _secure.write(key: 'vault.pin.failures', value: '0');
    await _secure.write(key: 'vault.biometric', value: 'true');
    hasPin = true;
    biometricEnabled = true;
    _keyBytes = key;
    _data = _emptyData();
    isUnlocked = true;
    await _save();
    notifyListeners();
  }

  Future<bool> verifyPin(String pin) async {
    authMessage = null;
    final blockedUntil = int.tryParse(
          await _secure.read(key: 'vault.pin.blockedUntil') ?? '',
        ) ??
        0;
    if (DateTime.now().millisecondsSinceEpoch < blockedUntil) {
      authMessage = 'Terlalu banyak percobaan. Coba lagi sebentar.';
      return false;
    }

    final saltText = await _secure.read(key: 'vault.pin.salt');
    final hashText = await _secure.read(key: 'vault.pin.hash');
    if (saltText == null || hashText == null) {
      authMessage = 'PIN vault belum diatur.';
      return false;
    }
    final candidate = await _derivePin(pin, base64Decode(saltText));
    if (!_constantTimeEquals(candidate, base64Decode(hashText))) {
      final failures =
          (int.tryParse(await _secure.read(key: 'vault.pin.failures') ?? '') ??
                  0) +
              1;
      if (failures >= 5) {
        await _secure.write(key: 'vault.pin.failures', value: '0');
        await _secure.write(
          key: 'vault.pin.blockedUntil',
          value: '${DateTime.now().add(const Duration(seconds: 30)).millisecondsSinceEpoch}',
        );
        authMessage = 'Terlalu banyak percobaan. Tunggu 30 detik.';
      } else {
        await _secure.write(
          key: 'vault.pin.failures',
          value: '$failures',
        );
        authMessage = 'PIN tidak sesuai.';
      }
      return false;
    }
    await _secure.write(key: 'vault.pin.failures', value: '0');
    await _secure.delete(key: 'vault.pin.blockedUntil');
    await unlockData();
    return true;
  }

  Future<void> unlockData() async {
    final keyText = await _secure.read(key: 'vault.data.key');
    if (keyText == null) {
      throw StateError('Kunci vault tidak ditemukan. Buat vault baru.');
    }
    _keyBytes = base64Decode(keyText);
    final envelopeText = await _secure.read(key: 'vault.data');
    if (envelopeText == null) {
      _data = _emptyData();
      await _save();
    } else {
      final envelope = jsonDecode(envelopeText) as Map<String, dynamic>;
      final box = SecretBox(
        base64Decode(envelope['ciphertext'] as String),
        nonce: base64Decode(envelope['nonce'] as String),
        mac: Mac(base64Decode(envelope['mac'] as String)),
      );
      final cleartext = await _cipher.decrypt(
        box,
        secretKey: SecretKey(_keyBytes!),
      );
      _data = _normalizeData(
        jsonDecode(utf8.decode(cleartext)) as Map<String, dynamic>,
      );
    }
    isUnlocked = true;
    notifyListeners();
  }

  Map<String, dynamic> _normalizeData(Map<String, dynamic> input) {
    final defaults = _emptyData();
    return {
      ...defaults,
      ...input,
      'profile': {
        ...Map<String, dynamic>.from(defaults['profile'] as Map),
        ...Map<String, dynamic>.from(input['profile'] as Map? ?? {}),
      },
      'journals': _mapList(input['journals']),
      'notes': _mapList(input['notes']),
      'folders': List<String>.from(input['folders'] as List? ?? defaults['folders'] as List),
    };
  }

  Future<void> _save() async {
    if (_keyBytes == null) return;
    final random = Random.secure();
    final nonce = List<int>.generate(12, (_) => random.nextInt(256));
    final box = await _cipher.encrypt(
      utf8.encode(jsonEncode(_data)),
      secretKey: SecretKey(_keyBytes!),
      nonce: nonce,
    );
    await _secure.write(
      key: 'vault.data',
      value: jsonEncode({
        'version': 1,
        'nonce': base64Encode(box.nonce),
        'ciphertext': base64Encode(box.cipherText),
        'mac': base64Encode(box.mac.bytes),
      }),
    );
  }

  Future<void> lock() async {
    _keyBytes = null;
    _data = _emptyData();
    isUnlocked = false;
    notifyListeners();
  }

  Future<void> setDarkMode(bool value) async {
    _data['darkMode'] = value;
    await _save();
    notifyListeners();
  }

  Future<void> setBiometricEnabled(bool value) async {
    await _secure.write(key: 'vault.biometric', value: '$value');
    biometricEnabled = value;
    notifyListeners();
  }

  Future<void> updateProfile(Map<String, dynamic> value) async {
    _data['profile'] = value;
    await _save();
    notifyListeners();
  }

  Future<void> addJournal(Map<String, dynamic> entry) async {
    final list = journals;
    list.insert(0, entry);
    _data['journals'] = list;
    await _save();
    notifyListeners();
  }

  Future<void> deleteJournal(int index) async {
    final list = journals..removeAt(index);
    _data['journals'] = list;
    await _save();
    notifyListeners();
  }

  Future<void> addNote(Map<String, dynamic> note) async {
    final list = notes;
    list.insert(0, note);
    _data['notes'] = list;
    await _save();
    notifyListeners();
  }

  Future<void> deleteNote(int index) async {
    final list = notes..removeAt(index);
    _data['notes'] = list;
    await _save();
    notifyListeners();
  }

  Future<void> updateNote(int index, Map<String, dynamic> note) async {
    final list = notes;
    list[index] = note;
    _data['notes'] = list;
    await _save();
    notifyListeners();
  }

  Future<void> addFolder(String name) async {
    final list = folders;
    if (list.contains(name)) {
      throw const FormatException('Folder dengan nama itu sudah ada.');
    }
    list.add(name);
    _data['folders'] = list;
    await _save();
    notifyListeners();
  }

  Future<void> deleteFolder(String name) async {
    final list = folders..remove(name);
    _data['folders'] = list;
    await _save();
    notifyListeners();
  }

  Future<void> setReport(String value) async {
    _data['report'] = value;
    await _save();
  }

  Future<void> setJournalFormat(String value) async {
    _data['journalFormat'] = value;
    await _save();
    notifyListeners();
  }

  Future<void> syncJournalsToReport() async {
    final lines = journals
        .map((entry) =>
            '- ${entry['date']}: ${entry['activity']}')
        .join('\n');
    if (lines.isEmpty) return;
    final current = report.trim();
    _data['report'] = [
      if (current.isNotEmpty) current,
      'Ringkasan jurnal kegiatan',
      lines,
    ].join('\n\n');
    await _save();
    notifyListeners();
  }

  Future<String> createBackup(String passphrase) async {
    if (passphrase.length < 12) {
      throw const FormatException('Passphrase backup minimal 12 karakter.');
    }
    const iterations = 310000;
    final random = Random.secure();
    final salt = List<int>.generate(16, (_) => random.nextInt(256));
    final nonce = List<int>.generate(12, (_) => random.nextInt(256));
    final kdf = Pbkdf2(
      macAlgorithm: Hmac.sha256(),
      iterations: iterations,
      bits: 256,
    );
    final wrappingKey = await kdf.deriveKey(
      secretKey: SecretKey(utf8.encode(passphrase)),
      nonce: salt,
    );
    final box = await _cipher.encrypt(
      utf8.encode(jsonEncode(_data)),
      secretKey: wrappingKey,
      nonce: nonce,
    );
    return jsonEncode({
      'version': 1,
      'kdf': 'PBKDF2-SHA-256',
      'iterations': iterations,
      'salt': base64Encode(salt),
      'nonce': base64Encode(box.nonce),
      'ciphertext': base64Encode(box.cipherText),
      'mac': base64Encode(box.mac.bytes),
    });
  }

  Future<void> restoreBackup(String serialized, String passphrase) async {
    final envelope = jsonDecode(serialized) as Map<String, dynamic>;
    final iterations = envelope['iterations'];
    if (envelope['version'] != 1 ||
        envelope['kdf'] != 'PBKDF2-SHA-256' ||
        iterations is! int ||
        iterations < 100000 ||
        iterations > 1000000) {
      throw const FormatException('Format backup tidak didukung.');
    }
    final kdf = Pbkdf2(
      macAlgorithm: Hmac.sha256(),
      iterations: iterations,
      bits: 256,
    );
    final key = await kdf.deriveKey(
      secretKey: SecretKey(utf8.encode(passphrase)),
      nonce: base64Decode(envelope['salt'] as String),
    );
    final cleartext = await _cipher.decrypt(
      SecretBox(
        base64Decode(envelope['ciphertext'] as String),
        nonce: base64Decode(envelope['nonce'] as String),
        mac: Mac(base64Decode(envelope['mac'] as String)),
      ),
      secretKey: key,
    );
    _data = _normalizeData(
      jsonDecode(utf8.decode(cleartext)) as Map<String, dynamic>,
    );
    await _save();
    notifyListeners();
  }
}

class VaultReportApp extends StatefulWidget {
  const VaultReportApp({required this.store, super.key});

  final VaultStore store;

  @override
  State<VaultReportApp> createState() => _VaultReportAppState();
}

class _VaultReportAppState extends State<VaultReportApp> {
  @override
  void initState() {
    super.initState();
    widget.store.initialize();
  }

  @override
  Widget build(BuildContext context) {
    return AnimatedBuilder(
      animation: widget.store,
      builder: (context, _) {
        final dark = widget.store.darkMode;
        return MaterialApp(
          title: 'VaultReport AI',
          debugShowCheckedModeBanner: false,
          themeMode: dark ? ThemeMode.dark : ThemeMode.light,
          theme: _theme(Brightness.light),
          darkTheme: _theme(Brightness.dark),
          home: !widget.store.ready
              ? const _LoadingScreen()
              : AnimatedSwitcher(
                  duration: const Duration(milliseconds: 420),
                  switchInCurve: Curves.easeOutCubic,
                  switchOutCurve: Curves.easeInCubic,
                  transitionBuilder: (child, animation) => FadeTransition(
                    opacity: animation,
                    child: ScaleTransition(
                      scale: Tween<double>(begin: .97, end: 1).animate(animation),
                      child: child,
                    ),
                  ),
                  child: widget.store.isUnlocked
                      ? HomeShell(
                          key: const ValueKey('home'),
                          store: widget.store,
                        )
                      : EntryScreen(
                          key: const ValueKey('entry'),
                          store: widget.store,
                        ),
                ),
        );
      },
    );
  }

  ThemeData _theme(Brightness brightness) {
    final scheme = ColorScheme.fromSeed(
      seedColor: _indigo,
      brightness: brightness,
      surface: brightness == Brightness.dark
          ? const Color(0xFF111827)
          : const Color(0xFFFFFFFF),
    );
    return ThemeData(
      useMaterial3: true,
      colorScheme: scheme,
      scaffoldBackgroundColor:
          brightness == Brightness.dark ? const Color(0xFF080E1B) : const Color(0xFFF1F5F9),
      appBarTheme: AppBarTheme(
        backgroundColor: scheme.surface,
        surfaceTintColor: Colors.transparent,
        titleTextStyle: TextStyle(
          color: scheme.onSurface,
          fontSize: 20,
          fontWeight: FontWeight.w750,
        ),
      ),
      cardTheme: CardThemeData(
        color: scheme.surface,
        elevation: 0,
        margin: EdgeInsets.zero,
        shape: RoundedRectangleBorder(
          borderRadius: BorderRadius.circular(22),
          side: BorderSide(color: scheme.outlineVariant.withValues(alpha: .55)),
        ),
      ),
      inputDecorationTheme: InputDecorationTheme(
        filled: true,
        fillColor: scheme.surfaceContainerHighest.withValues(alpha: .45),
        border: OutlineInputBorder(
          borderRadius: BorderRadius.circular(14),
          borderSide: BorderSide(color: scheme.outlineVariant),
        ),
        enabledBorder: OutlineInputBorder(
          borderRadius: BorderRadius.circular(14),
          borderSide: BorderSide(color: scheme.outlineVariant),
        ),
      ),
    );
  }
}

class _LoadingScreen extends StatelessWidget {
  const _LoadingScreen();

  @override
  Widget build(BuildContext context) => const Scaffold(
        body: Center(child: CircularProgressIndicator()),
      );
}

class EntryScreen extends StatefulWidget {
  const EntryScreen({required this.store, super.key});

  final VaultStore store;

  @override
  State<EntryScreen> createState() => _EntryScreenState();
}

class _EntryScreenState extends State<EntryScreen>
    with TickerProviderStateMixin {
  final _auth = LocalAuthentication();
  late final _ambient = AnimationController(
    vsync: this,
    duration: const Duration(milliseconds: 3500),
  )..repeat(reverse: true);
  late final _entrance = AnimationController(
    vsync: this,
    duration: const Duration(milliseconds: 1100),
  )..forward();
  late final _pulse = AnimationController(
    vsync: this,
    duration: const Duration(milliseconds: 1800),
  )..repeat();
  bool _ready = false;
  bool _busy = false;
  bool _success = false;

  @override
  void initState() {
    super.initState();
    Future<void>.delayed(const Duration(milliseconds: 1600), () {
      if (mounted) setState(() => _ready = true);
    });
  }

  @override
  void dispose() {
    _ambient.dispose();
    _entrance.dispose();
    _pulse.dispose();
    super.dispose();
  }

  void _message(String value) {
    if (!mounted) return;
    ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(value)));
  }

  Future<void> _biometric() async {
    if (!_ready || _busy) return;
    if (!widget.store.hasPin) {
      await _pinDialog(create: true);
      return;
    }
    if (!widget.store.biometricEnabled) {
      _message('Biometrik belum diaktifkan dari tab Brankas.');
      return;
    }
    setState(() => _busy = true);
    try {
      if (!await _auth.isDeviceSupported() ||
          !await _auth.canCheckBiometrics) {
        _message('Biometrik tidak tersedia di perangkat ini. Gunakan PIN.');
        return;
      }
      final success = await _auth.authenticate(
        localizedReason: 'Verifikasi untuk membuka VaultReport AI',
        options: const AuthenticationOptions(
          biometricOnly: true,
          stickyAuth: true,
        ),
      );
      if (success && mounted) {
        setState(() => _success = true);
        await widget.store.unlockData();
      }
    } on PlatformException {
      _message('Autentikasi biometrik gagal. Coba lagi atau gunakan PIN.');
    } catch (error) {
      _message('Vault tidak dapat dibuka: $error');
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _pinDialog({required bool create}) async {
    final pin = TextEditingController();
    final confirm = TextEditingController();
    final formKey = GlobalKey<FormState>();
    final result = await showDialog<List<String>>(
      context: context,
      barrierDismissible: false,
      builder: (dialogContext) => AlertDialog(
        title: Text(create ? 'Buat PIN vault' : 'Masukkan PIN'),
        content: Form(
          key: formKey,
          child: Column(
            mainAxisSize: MainAxisSize.min,
            children: [
              TextFormField(
                controller: pin,
                autofocus: true,
                obscureText: true,
                keyboardType: TextInputType.number,
                inputFormatters: [
                  FilteringTextInputFormatter.digitsOnly,
                  LengthLimitingTextInputFormatter(6),
                ],
                decoration: const InputDecoration(labelText: 'PIN 6 digit'),
                validator: (value) => value?.length == 6
                    ? null
                    : 'Masukkan tepat 6 digit.',
              ),
              if (create) ...[
                const SizedBox(height: 12),
                TextFormField(
                  controller: confirm,
                  obscureText: true,
                  keyboardType: TextInputType.number,
                  inputFormatters: [
                    FilteringTextInputFormatter.digitsOnly,
                    LengthLimitingTextInputFormatter(6),
                  ],
                  decoration:
                      const InputDecoration(labelText: 'Ulangi PIN'),
                  validator: (value) =>
                      value == pin.text ? null : 'PIN tidak cocok.',
                ),
              ],
            ],
          ),
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(dialogContext),
            child: const Text('Batal'),
          ),
          FilledButton(
            onPressed: () {
              if (formKey.currentState?.validate() != true) return;
              Navigator.pop(
                dialogContext,
                create ? [pin.text, confirm.text] : [pin.text],
              );
            },
            child: Text(create ? 'Simpan PIN' : 'Buka vault'),
          ),
        ],
      ),
    );
    pin.dispose();
    confirm.dispose();
    if (result == null || !mounted) return;
    setState(() => _busy = true);
    try {
      if (create) {
        await widget.store.setupPin(result.first);
      } else if (!await widget.store.verifyPin(result.first)) {
        _message(widget.store.authMessage ?? 'PIN tidak sesuai.');
      }
    } catch (error) {
      _message('Autentikasi gagal: $error');
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final badge = CurvedAnimation(
      parent: _entrance,
      curve: const Interval(0, .55, curve: Curves.easeOutCubic),
    );
    final logo = CurvedAnimation(
      parent: _entrance,
      curve: const Interval(.08, .68, curve: Curves.easeOutCubic),
    );
    final title = CurvedAnimation(
      parent: _entrance,
      curve: const Interval(.32, 1, curve: Curves.easeOutCubic),
    );
    return Scaffold(
      body: Stack(
        fit: StackFit.expand,
        children: [
          const DecoratedBox(
            decoration: BoxDecoration(
              gradient: LinearGradient(
                begin: Alignment.topLeft,
                end: Alignment.bottomRight,
                colors: [_navy, Color(0xFF1E1B4B)],
              ),
            ),
          ),
          AnimatedBuilder(
            animation: _ambient,
            builder: (context, _) => Stack(
              children: [
                _Glow(
                  alignment: Alignment(-1.1 + _ambient.value * .2, -.75),
                  color: const Color(0x665B5CF6),
                ),
                _Glow(
                  alignment: Alignment(1.05 - _ambient.value * .2, .8),
                  color: const Color(0x4434D399),
                ),
              ],
            ),
          ),
          SafeArea(
            child: Center(
              child: SingleChildScrollView(
                padding: const EdgeInsets.symmetric(horizontal: 28, vertical: 22),
                child: Column(
                  mainAxisSize: MainAxisSize.min,
                  children: [
                    FadeTransition(
                      opacity: badge,
                      child: SlideTransition(
                        position: Tween<Offset>(
                          begin: const Offset(0, -.25),
                          end: Offset.zero,
                        ).animate(badge),
                        child: const _SecurityBadge(
                          label: 'Offline-First  •  AES-256-GCM',
                        ),
                      ),
                    ),
                    const SizedBox(height: 38),
                    FadeTransition(
                      opacity: logo,
                      child: ScaleTransition(
                        scale: Tween<double>(begin: .85, end: 1).animate(
                          CurvedAnimation(
                            parent: _entrance,
                            curve: Curves.easeOutCubic,
                          ),
                        ),
                        child: AnimatedContainer(
                          duration: const Duration(milliseconds: 240),
                          width: 108,
                          height: 108,
                          decoration: BoxDecoration(
                            borderRadius: BorderRadius.circular(32),
                            gradient: LinearGradient(
                              colors: _success
                                  ? const [_emerald, Color(0xFF34D399)]
                                  : const [Color(0xFF6366F1), Color(0xFF8B5CF6)],
                            ),
                            boxShadow: [
                              BoxShadow(
                                color: (_success ? _emerald : _indigo)
                                    .withValues(alpha: .34),
                                blurRadius: 38,
                                spreadRadius: 3,
                              ),
                            ],
                          ),
                          child: Icon(
                            _success
                                ? Icons.check_rounded
                                : Icons.shield_rounded,
                            size: 56,
                            color: Colors.white,
                          ),
                        ),
                      ),
                    ),
                    const SizedBox(height: 24),
                    FadeTransition(
                      opacity: title,
                      child: SlideTransition(
                        position: Tween<Offset>(
                          begin: const Offset(0, .08),
                          end: Offset.zero,
                        ).animate(title),
                        child: Column(
                          children: [
                            const Text(
                              'VaultReport AI',
                              style: TextStyle(
                                color: Colors.white,
                                fontSize: 29,
                                fontWeight: FontWeight.w800,
                                letterSpacing: -.5,
                              ),
                            ),
                            const SizedBox(height: 9),
                            Text(
                              'Pusat Data Pribadi, Jurnal PKL & Laporan',
                              textAlign: TextAlign.center,
                              style: TextStyle(
                                color: Colors.white.withValues(alpha: .7),
                                height: 1.5,
                              ),
                            ),
                          ],
                        ),
                      ),
                    ),
                    const SizedBox(height: 44),
                    AnimatedBuilder(
                      animation: _pulse,
                      builder: (context, _) => SizedBox(
                        width: 100,
                        height: 100,
                        child: Stack(
                          alignment: Alignment.center,
                          children: [
                            if (_ready && !_success)
                              Opacity(
                                opacity: 1 - _pulse.value,
                                child: Transform.scale(
                                  scale: .75 + _pulse.value * .55,
                                  child: Container(
                                    decoration: BoxDecoration(
                                      shape: BoxShape.circle,
                                      border: Border.all(
                                        color: _emerald.withValues(alpha: .7),
                                        width: 1.5,
                                      ),
                                    ),
                                  ),
                                ),
                              ),
                            Material(
                              color: Colors.white.withValues(alpha: .1),
                              shape: CircleBorder(
                                side: BorderSide(
                                  color: _emerald.withValues(alpha: .7),
                                ),
                              ),
                              child: InkWell(
                                customBorder: const CircleBorder(),
                                onTap: _ready && !_busy ? _biometric : null,
                                child: SizedBox(
                                  width: 72,
                                  height: 72,
                                  child: Icon(
                                    _success
                                        ? Icons.check_rounded
                                        : Icons.fingerprint,
                                    size: 36,
                                    color: _emerald,
                                  ),
                                ),
                              ),
                            ),
                          ],
                        ),
                      ),
                    ),
                    const SizedBox(height: 10),
                    Text(
                      _busy
                          ? 'Memverifikasi…'
                          : 'Sentuh sensor untuk membuka brankas',
                      style: const TextStyle(
                        color: Colors.white70,
                        fontSize: 12,
                      ),
                    ),
                    const SizedBox(height: 22),
                    SizedBox(
                      width: double.infinity,
                      child: OutlinedButton.icon(
                        onPressed:
                            _ready && !_busy ? () => _pinDialog(create: !widget.store.hasPin) : null,
                        icon: const Icon(Icons.lock_outline),
                        label: Text(widget.store.hasPin
                            ? 'Masuk dengan PIN (6 Digit)'
                            : 'Buat PIN (6 Digit)'),
                        style: OutlinedButton.styleFrom(
                          foregroundColor: Colors.white,
                          side: BorderSide(
                            color: Colors.white.withValues(alpha: .25),
                          ),
                          padding: const EdgeInsets.symmetric(vertical: 15),
                          shape: RoundedRectangleBorder(
                            borderRadius: BorderRadius.circular(17),
                          ),
                        ),
                      ),
                    ),
                    const SizedBox(height: 15),
                    Text(
                      'PIN melindungi akses; data vault dienkripsi saat tersimpan.',
                      textAlign: TextAlign.center,
                      style: TextStyle(
                        color: Colors.white.withValues(alpha: .48),
                        fontSize: 10,
                      ),
                    ),
                  ],
                ),
              ),
            ),
          ),
        ],
      ),
    );
  }
}

class _Glow extends StatelessWidget {
  const _Glow({required this.alignment, required this.color});

  final Alignment alignment;
  final Color color;

  @override
  Widget build(BuildContext context) => Align(
        alignment: alignment,
        child: ImageFiltered(
          imageFilter: ImageFilter.blur(sigmaX: 65, sigmaY: 65),
          child: Container(
            width: 260,
            height: 260,
            decoration: BoxDecoration(color: color, shape: BoxShape.circle),
          ),
        ),
      );
}

class _SecurityBadge extends StatelessWidget {
  const _SecurityBadge({required this.label});

  final String label;

  @override
  Widget build(BuildContext context) => Container(
        padding: const EdgeInsets.symmetric(horizontal: 13, vertical: 8),
        decoration: BoxDecoration(
          color: Colors.white.withValues(alpha: .08),
          borderRadius: BorderRadius.circular(30),
          border: Border.all(color: Colors.white.withValues(alpha: .16)),
        ),
        child: Row(
          mainAxisSize: MainAxisSize.min,
          children: [
            const Icon(Icons.verified_user_outlined,
                size: 15, color: Color(0xFF6EE7B7)),
            const SizedBox(width: 7),
            Text(
              label,
              style: const TextStyle(
                color: Color(0xFFA7F3D0),
                fontSize: 11,
                fontWeight: FontWeight.w700,
              ),
            ),
          ],
        ),
      );
}

class HomeShell extends StatefulWidget {
  const HomeShell({required this.store, super.key});

  final VaultStore store;

  @override
  State<HomeShell> createState() => _HomeShellState();
}

class _HomeShellState extends State<HomeShell> {
  int _tab = 0;
  static const _labels = [
    'Beranda',
    'Jurnal PKL',
    'Catatan',
    'Laporan',
    'Brankas',
  ];

  void _showMessage(String value) {
    ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(value)));
  }

  Future<void> _addJournal() async {
    final entry = await showModalBottomSheet<Map<String, dynamic>>(
      context: context,
      isScrollControlled: true,
      useSafeArea: true,
      builder: (_) => const _JournalForm(),
    );
    if (entry == null) return;
    try {
      await widget.store.addJournal(entry);
    } catch (error) {
      _showMessage('Jurnal gagal disimpan: $error');
    }
  }

  Future<void> _addNote() async {
    final note = await showModalBottomSheet<Map<String, dynamic>>(
      context: context,
      isScrollControlled: true,
      useSafeArea: true,
      builder: (_) => const _NoteForm(),
    );
    if (note == null) return;
    try {
      await widget.store.addNote(note);
    } catch (error) {
      _showMessage('Catatan gagal disimpan: $error');
    }
  }

  Future<void> _quickAction(int index) async {
    switch (index) {
      case 0:
        setState(() => _tab = 1);
        await _addJournal();
      case 1:
        setState(() => _tab = 1);
        _showMessage('OCR format belum diintegrasikan; Anda bisa pilih format secara manual.');
      case 2:
        setState(() => _tab = 2);
        await _addNote();
      case 3:
        setState(() => _tab = 4);
    }
  }

  @override
  Widget build(BuildContext context) {
    final store = widget.store;
    final pages = [
      _HomePage(store: store, onAction: _quickAction),
      _JournalPage(store: store, onScan: () => _quickAction(1)),
      _NotesPage(store: store, onAdd: _addNote),
      _ReportPage(store: store),
      _VaultPage(store: store),
    ];
    return Scaffold(
      appBar: AppBar(
        title: Text(_labels[_tab]),
        actions: [
          IconButton(
            tooltip: store.darkMode ? 'Mode terang' : 'Mode gelap',
            onPressed: () => store.setDarkMode(!store.darkMode),
            icon: Icon(store.darkMode ? Icons.light_mode : Icons.dark_mode),
          ),
          IconButton(
            tooltip: 'Kunci vault',
            onPressed: store.lock,
            icon: const Icon(Icons.lock_outline),
          ),
        ],
      ),
      body: IndexedStack(index: _tab, children: pages),
      floatingActionButton: _tab == 1
          ? FloatingActionButton.extended(
              onPressed: _addJournal,
              icon: const Icon(Icons.add),
              label: const Text('Catat Cepat'),
            )
          : _tab == 2
              ? FloatingActionButton.extended(
                  onPressed: _addNote,
                  icon: const Icon(Icons.add),
                  label: const Text('Catatan Baru'),
                )
              : null,
      bottomNavigationBar: NavigationBar(
        selectedIndex: _tab,
        onDestinationSelected: (index) => setState(() => _tab = index),
        destinations: const [
          NavigationDestination(
              icon: Icon(Icons.home_outlined), label: 'Beranda'),
          NavigationDestination(
              icon: Icon(Icons.menu_book_outlined), label: 'Jurnal'),
          NavigationDestination(
              icon: Icon(Icons.sticky_note_2_outlined), label: 'Catatan'),
          NavigationDestination(
              icon: Icon(Icons.description_outlined), label: 'Laporan'),
          NavigationDestination(
              icon: Icon(Icons.shield_outlined), label: 'Brankas'),
        ],
      ),
    );
  }
}

class _HomePage extends StatelessWidget {
  const _HomePage({required this.store, required this.onAction});

  final VaultStore store;
  final ValueChanged<int> onAction;

  @override
  Widget build(BuildContext context) {
    final profile = store.profile;
    final name = (profile['name'] as String? ?? '').trim();
    final company = (profile['company'] as String? ?? '').trim();
    final progress = (profile['progress'] as num? ?? 0).toDouble().clamp(0, 100);
    final hour = DateTime.now().hour;
    final greeting = hour < 11
        ? 'Selamat Pagi'
        : hour < 15
            ? 'Selamat Siang'
            : hour < 19
                ? 'Selamat Sore'
                : 'Selamat Malam';
    final recentNotes = store.notes.take(2).toList();
    return ListView(
      padding: const EdgeInsets.fromLTRB(18, 12, 18, 104),
      children: [
        Row(
          children: [
            Expanded(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text(greeting,
                      style: TextStyle(color: Theme.of(context).hintColor)),
                  const SizedBox(height: 3),
                  Text(
                    name.isEmpty ? 'Lengkapi profil Anda' : name,
                    style: Theme.of(context).textTheme.titleLarge?.copyWith(
                          fontWeight: FontWeight.w800,
                        ),
                  ),
                ],
              ),
            ),
            const _StatusPill(
              label: 'Terenkripsi',
              icon: Icons.verified_user_outlined,
              color: _emerald,
            ),
          ],
        ),
        const SizedBox(height: 18),
        _ProjectCard(
          company: company,
          progress: progress,
          profile: profile,
        ),
        const SizedBox(height: 22),
        const _SectionTitle('Aksi Cepat'),
        const SizedBox(height: 11),
        GridView.count(
          crossAxisCount: 2,
          childAspectRatio: 1.72,
          crossAxisSpacing: 11,
          mainAxisSpacing: 11,
          shrinkWrap: true,
          physics: const NeverScrollableScrollPhysics(),
          children: [
            _QuickActionCard(
              title: 'Catat Jurnal',
              icon: Icons.add_circle_outline,
              color: const Color(0xFFD97706),
              background: const Color(0xFFFFF7ED),
              onTap: () => onAction(0),
            ),
            _QuickActionCard(
              title: 'Scan Contoh',
              icon: Icons.document_scanner_outlined,
              color: _indigo,
              background: const Color(0xFFEEF2FF),
              onTap: () => onAction(1),
            ),
            _QuickActionCard(
              title: 'Catatan Baru',
              icon: Icons.sticky_note_2_outlined,
              color: const Color(0xFF0F766E),
              background: const Color(0xFFF0FDFA),
              onTap: () => onAction(2),
            ),
            _QuickActionCard(
              title: 'Brankas File',
              icon: Icons.lock_outline,
              color: const Color(0xFF059669),
              background: const Color(0xFFECFDF5),
              onTap: () => onAction(3),
            ),
          ],
        ),
        const SizedBox(height: 23),
        const _SectionTitle('Draf & Catatan Terbaru'),
        const SizedBox(height: 10),
        Card(
          child: Padding(
            padding: const EdgeInsets.symmetric(horizontal: 15, vertical: 3),
            child: Column(
              children: [
                _RecentRow(
                  icon: Icons.description_outlined,
                  title: 'Draf Laporan PKL',
                  subtitle: store.report.trim().isEmpty
                      ? 'Belum ada draf'
                      : 'Tersimpan di vault',
                ),
                for (final note in recentNotes)
                  _RecentRow(
                    icon: Icons.sticky_note_2_outlined,
                    title: note['title'] as String? ?? 'Catatan',
                    subtitle: note['category'] as String? ?? 'Catatan',
                  ),
                if (recentNotes.isEmpty)
                  const _RecentRow(
                    icon: Icons.info_outline,
                    title: 'Belum ada catatan',
                    subtitle: 'Catatan terbaru akan muncul di sini',
                  ),
              ],
            ),
          ),
        ),
      ],
    );
  }
}

class _ProjectCard extends StatelessWidget {
  const _ProjectCard({
    required this.company,
    required this.progress,
    required this.profile,
  });

  final String company;
  final double progress;
  final Map<String, dynamic> profile;

  @override
  Widget build(BuildContext context) {
    final start = profile['startDate'] as String? ?? '';
    final end = profile['endDate'] as String? ?? '';
    final projectLabel = company.isEmpty ? 'Atur proyek PKL di Brankas' : 'PKL - $company';
    final detail = start.isNotEmpty && end.isNotEmpty
        ? '$start — $end'
        : 'Perbarui profil untuk mengatur periode PKL';
    return Container(
      padding: const EdgeInsets.all(19),
      decoration: BoxDecoration(
        borderRadius: BorderRadius.circular(25),
        gradient: const LinearGradient(
          colors: [Color(0xFF4F46E5), Color(0xFF6D48DB), Color(0xFF7C3AED)],
          begin: Alignment.topLeft,
          end: Alignment.bottomRight,
        ),
        boxShadow: const [
          BoxShadow(
            color: Color(0x334F46E5),
            blurRadius: 22,
            offset: Offset(0, 10),
          ),
        ],
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    const _GlassLabel('PROYEK AKTIF'),
                    const SizedBox(height: 13),
                    Text(
                      projectLabel,
                      style: const TextStyle(
                        color: Colors.white,
                        fontSize: 17,
                        fontWeight: FontWeight.w750,
                      ),
                    ),
                    const SizedBox(height: 5),
                    Text(detail,
                        style: const TextStyle(
                            color: Color(0xFFDDE4FF), fontSize: 12)),
                  ],
                ),
              ),
              Container(
                width: 52,
                height: 52,
                decoration: BoxDecoration(
                  color: Colors.white.withValues(alpha: .2),
                  borderRadius: BorderRadius.circular(17),
                  border: Border.all(color: Colors.white24),
                ),
                alignment: Alignment.center,
                child: Text(
                  '${progress.toInt()}%',
                  style: const TextStyle(
                    color: Colors.white,
                    fontWeight: FontWeight.w800,
                  ),
                ),
              ),
            ],
          ),
          const SizedBox(height: 18),
          ClipRRect(
            borderRadius: BorderRadius.circular(20),
            child: LinearProgressIndicator(
              value: progress / 100,
              minHeight: 8,
              backgroundColor: Colors.black.withValues(alpha: .2),
              valueColor:
                  const AlwaysStoppedAnimation<Color>(Color(0xFF6EE7B7)),
            ),
          ),
          const SizedBox(height: 8),
          Text(
            '${progress.toInt()}% progres proyek',
            style: const TextStyle(color: Color(0xFFE0E7FF), fontSize: 11),
          ),
        ],
      ),
    );
  }
}

class _JournalPage extends StatelessWidget {
  const _JournalPage({required this.store, required this.onScan});

  final VaultStore store;
  final VoidCallback onScan;

  @override
  Widget build(BuildContext context) {
    final entries = store.journals;
    return ListView(
      padding: const EdgeInsets.fromLTRB(18, 12, 18, 105),
      children: [
        Row(
          children: [
            const Expanded(child: _SectionTitle('Jurnal Harian')),
            OutlinedButton.icon(
              onPressed: onScan,
              icon: const Icon(Icons.document_scanner_outlined, size: 17),
              label: const Text('Scan Format'),
            ),
          ],
        ),
        const SizedBox(height: 12),
        Card(
          child: ListTile(
            leading: const _IconTile(
              icon: Icons.table_chart_outlined,
              color: _indigo,
              background: Color(0xFFEEF2FF),
            ),
            title: Text('Format: ${store.journalFormat}',
                style: const TextStyle(fontWeight: FontWeight.w700)),
            subtitle: const Text('Format logbook yang digunakan'),
          ),
        ),
        const SizedBox(height: 14),
        if (entries.isEmpty)
          const _EmptyCard(
            icon: Icons.menu_book_outlined,
            title: 'Belum ada entri jurnal',
            detail: 'Gunakan Catat Cepat untuk mencatat aktivitas PKL.',
          ),
        for (var index = 0; index < entries.length; index++)
          Padding(
            padding: const EdgeInsets.only(bottom: 11),
            child: _JournalCard(
              entry: entries[index],
              onDelete: () => store.deleteJournal(index),
            ),
          ),
        const SizedBox(height: 8),
        FilledButton.tonalIcon(
          onPressed: entries.isEmpty
              ? null
              : () async {
                  try {
                    await store.syncJournalsToReport();
                    if (context.mounted) {
                      ScaffoldMessenger.of(context).showSnackBar(
                        const SnackBar(
                          content: Text('Entri jurnal disinkronkan ke draf laporan.'),
                        ),
                      );
                    }
                  } catch (error) {
                    if (context.mounted) {
                      ScaffoldMessenger.of(context).showSnackBar(
                        SnackBar(content: Text('Gagal menyinkronkan: $error')),
                      );
                    }
                  }
                },
          icon: const Icon(Icons.sync),
          label: Text('Sinkron ke Laporan · ${entries.length} entri'),
        ),
      ],
    );
  }
}

class _JournalCard extends StatelessWidget {
  const _JournalCard({required this.entry, required this.onDelete});

  final Map<String, dynamic> entry;
  final VoidCallback onDelete;

  @override
  Widget build(BuildContext context) {
    final approved = entry['status'] == 'Disetujui';
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(15),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(
              children: [
                Expanded(
                  child: Text(
                    _dateText(entry['date'] as String? ?? ''),
                    style: TextStyle(
                      color: Theme.of(context).colorScheme.primary,
                      fontSize: 12,
                      fontWeight: FontWeight.w750,
                    ),
                  ),
                ),
                _StatusPill(
                  label: entry['status'] as String? ?? 'Menunggu Paraf',
                  icon: approved ? Icons.check_circle : Icons.schedule,
                  color: approved ? _emerald : const Color(0xFFD97706),
                ),
                PopupMenuButton<String>(
                  onSelected: (value) {
                    if (value == 'delete') onDelete();
                  },
                  itemBuilder: (_) => const [
                    PopupMenuItem(value: 'delete', child: Text('Hapus entri')),
                  ],
                ),
              ],
            ),
            const SizedBox(height: 8),
            Text(
              entry['activity'] as String? ?? '',
              style: const TextStyle(height: 1.5),
            ),
            const Divider(height: 20),
            Row(
              children: [
                const Icon(Icons.schedule, size: 15),
                const SizedBox(width: 5),
                Text(
                  '${entry['start'] ?? '--:--'} – ${entry['end'] ?? '--:--'}',
                  style: TextStyle(
                    color: Theme.of(context).hintColor,
                    fontSize: 11,
                  ),
                ),
                const Spacer(),
                const Icon(Icons.attach_file, size: 15),
                const SizedBox(width: 4),
                Flexible(
                  child: Text(
                    entry['attachment'] as String? ?? 'Tanpa lampiran',
                    overflow: TextOverflow.ellipsis,
                    style: TextStyle(
                      color: Theme.of(context).hintColor,
                      fontSize: 11,
                    ),
                  ),
                ),
              ],
            ),
          ],
        ),
      ),
    );
  }
}

class _NotesPage extends StatefulWidget {
  const _NotesPage({required this.store, required this.onAdd});

  final VaultStore store;
  final VoidCallback onAdd;

  @override
  State<_NotesPage> createState() => _NotesPageState();
}

class _NotesPageState extends State<_NotesPage> {
  final _search = TextEditingController();
  String _category = 'Semua';
  static const _categories = ['Semua', 'Ide', 'PKL', 'Checklist', 'Privat'];

  @override
  void dispose() {
    _search.dispose();
    super.dispose();
  }

  Future<void> _openLocked(int index) async {
    final pin = await _requestPin(context);
    if (pin == null || !mounted) return;
    try {
      if (!await widget.store.verifyPin(pin)) {
        _message(widget.store.authMessage ?? 'PIN tidak sesuai.');
        return;
      }
      final note = widget.store.notes[index];
      note['locked'] = false;
      await widget.store.updateNote(index, note);
    } catch (error) {
      _message('Catatan tidak dapat dibuka: $error');
    }
  }

  void _message(String value) {
    ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(value)));
  }

  @override
  Widget build(BuildContext context) {
    final query = _search.text.toLowerCase();
    final notes = widget.store.notes
        .asMap()
        .entries
        .where((entry) {
          final note = entry.value;
          final category = note['category'] as String? ?? '';
          final title = (note['title'] as String? ?? '').toLowerCase();
          final body = (note['body'] as String? ?? '').toLowerCase();
          return (_category == 'Semua' || category == _category) &&
              ('$title $body').contains(query);
        })
        .toList();
    final pinned = notes
        .where((entry) => entry.value['pinned'] == true)
        .toList();
    final regular = notes
        .where((entry) => entry.value['pinned'] != true)
        .toList();
    return ListView(
      padding: const EdgeInsets.fromLTRB(18, 12, 18, 105),
      children: [
        TextField(
          controller: _search,
          onChanged: (_) => setState(() {}),
          decoration: const InputDecoration(
            prefixIcon: Icon(Icons.search),
            hintText: 'Cari catatan…',
          ),
        ),
        const SizedBox(height: 12),
        SizedBox(
          height: 39,
          child: ListView(
            scrollDirection: Axis.horizontal,
            children: [
              for (final category in _categories)
                Padding(
                  padding: const EdgeInsets.only(right: 7),
                  child: ChoiceChip(
                    label: Text(category),
                    selected: _category == category,
                    onSelected: (_) => setState(() => _category = category),
                  ),
                ),
            ],
          ),
        ),
        const SizedBox(height: 11),
        for (final entry in pinned)
          Padding(
            padding: const EdgeInsets.only(bottom: 11),
            child: _NoteCard(
              note: entry.value,
              onUnlock: () => _openLocked(entry.key),
              onDelete: () => widget.store.deleteNote(entry.key),
              onChecklistChanged: (item, checked) async {
                final note = entry.value;
                final values = List<bool>.from(note['checked'] as List? ?? []);
                if (item < values.length) {
                  values[item] = checked;
                  note['checked'] = values;
                  await widget.store.updateNote(entry.key, note);
                }
              },
            ),
          ),
        if (notes.isEmpty)
          const _EmptyCard(
            icon: Icons.sticky_note_2_outlined,
            title: 'Belum ada catatan',
            detail: 'Buat catatan, ide, atau checklist baru.',
          ),
        for (final entry in regular)
          Padding(
            padding: const EdgeInsets.only(bottom: 11),
            child: _NoteCard(
              note: entry.value,
              onUnlock: () => _openLocked(entry.key),
              onDelete: () => widget.store.deleteNote(entry.key),
              onChecklistChanged: (item, checked) async {
                final note = entry.value;
                final values = List<bool>.from(note['checked'] as List? ?? []);
                if (item < values.length) {
                  values[item] = checked;
                  note['checked'] = values;
                  await widget.store.updateNote(entry.key, note);
                }
              },
            ),
          ),
      ],
    );
  }
}

class _NoteCard extends StatelessWidget {
  const _NoteCard({
    required this.note,
    required this.onUnlock,
    required this.onDelete,
    required this.onChecklistChanged,
  });

  final Map<String, dynamic> note;
  final VoidCallback onUnlock;
  final VoidCallback onDelete;
  final void Function(int, bool) onChecklistChanged;

  @override
  Widget build(BuildContext context) {
    final locked = note['locked'] == true;
    final checklist = note['category'] == 'Checklist';
    final items = List<String>.from(note['checklist'] as List? ?? []);
    final checked = List<bool>.from(note['checked'] as List? ?? []);
    final pinned = note['pinned'] == true;
    return Card(
      color: pinned
          ? (Theme.of(context).brightness == Brightness.dark
              ? const Color(0xFF33200C)
              : const Color(0xFFFFFBEB))
          : null,
      child: Padding(
        padding: const EdgeInsets.all(15),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(
              children: [
                if (pinned) const Icon(Icons.push_pin, size: 16, color: Color(0xFFD97706)),
                if (pinned) const SizedBox(width: 5),
                Expanded(
                  child: Text(
                    note['title'] as String? ?? 'Catatan',
                    style: const TextStyle(fontWeight: FontWeight.w750),
                  ),
                ),
                _CategoryPill(note['category'] as String? ?? 'Umum'),
                PopupMenuButton<String>(
                  onSelected: (value) {
                    if (value == 'delete') onDelete();
                  },
                  itemBuilder: (_) => const [
                    PopupMenuItem(value: 'delete', child: Text('Hapus catatan')),
                  ],
                ),
              ],
            ),
            if (locked) ...[
              const SizedBox(height: 8),
              Text(
                '•••••• •••••• •••••••',
                style: TextStyle(color: Theme.of(context).hintColor),
              ),
              TextButton.icon(
                onPressed: onUnlock,
                icon: const Icon(Icons.lock_open, size: 16),
                label: const Text('Verifikasi PIN untuk membuka'),
              ),
            ] else if (checklist) ...[
              const SizedBox(height: 6),
              for (var index = 0; index < items.length; index++)
                CheckboxListTile(
                  contentPadding: EdgeInsets.zero,
                  dense: true,
                  value: index < checked.length ? checked[index] : false,
                  title: Text(
                    items[index],
                    style: TextStyle(
                      decoration: index < checked.length && checked[index]
                          ? TextDecoration.lineThrough
                          : null,
                      fontSize: 13,
                    ),
                  ),
                  onChanged: (value) =>
                      onChecklistChanged(index, value ?? false),
                ),
            ] else ...[
              const SizedBox(height: 8),
              Text(
                note['body'] as String? ?? '',
                style: TextStyle(
                  color: Theme.of(context).colorScheme.onSurfaceVariant,
                  height: 1.45,
                ),
              ),
            ],
          ],
        ),
      ),
    );
  }
}

class _ReportPage extends StatefulWidget {
  const _ReportPage({required this.store});

  final VaultStore store;

  @override
  State<_ReportPage> createState() => _ReportPageState();
}

class _ReportPageState extends State<_ReportPage> {
  late final TextEditingController _editor =
      TextEditingController(text: widget.store.report);
  Timer? _saveDebounce;

  @override
  void didUpdateWidget(covariant _ReportPage oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.store.report != widget.store.report &&
        widget.store.report != _editor.text) {
      _editor.text = widget.store.report;
    }
  }

  @override
  void dispose() {
    _saveDebounce?.cancel();
    _editor.dispose();
    super.dispose();
  }

  void _format(String prefix, String suffix) {
    final selection = _editor.selection;
    final text = _editor.text;
    final start = selection.start < 0 ? text.length : selection.start;
    final end = selection.end < 0 ? text.length : selection.end;
    final selected = text.substring(start, end);
    final replacement = '$prefix$selected$suffix';
    _editor.value = TextEditingValue(
      text: text.replaceRange(start, end, replacement),
      selection: TextSelection.collapsed(
        offset: start + replacement.length,
      ),
    );
    _saveDebounce?.cancel();
    widget.store.setReport(_editor.text);
  }

  @override
  Widget build(BuildContext context) {
    final store = widget.store;
    return ListView(
      padding: const EdgeInsets.fromLTRB(18, 12, 18, 28),
      children: [
        Row(
          children: [
            const Expanded(
              child: _SectionTitle('Editor Laporan'),
            ),
            const _StatusPill(
              label: 'AI belum terhubung',
              icon: Icons.info_outline,
              color: _indigo,
            ),
          ],
        ),
        const SizedBox(height: 12),
        OutlinedButton.icon(
          onPressed: () => ScaffoldMessenger.of(context).showSnackBar(
            const SnackBar(
              content: Text('Pembacaan PDF/DOCX dan OCR belum tersedia.'),
            ),
          ),
          icon: const Icon(Icons.upload_file),
          label: const Text('Pilih contoh laporan'),
        ),
        const SizedBox(height: 11),
        Card(
          child: Wrap(
            alignment: WrapAlignment.spaceAround,
            crossAxisAlignment: WrapCrossAlignment.center,
            children: [
              _FormatButton(label: 'B', onTap: () => _format('**', '**')),
              _FormatButton(label: 'I', italic: true, onTap: () => _format('_', '_')),
              _FormatButton(label: 'U', underline: true, onTap: () => _format('<u>', '</u>')),
              IconButton(
                tooltip: 'Daftar',
                onPressed: () => _format('\n• ', ''),
                icon: const Icon(Icons.format_list_bulleted),
              ),
              TextButton.icon(
                onPressed: () => ScaffoldMessenger.of(context).showSnackBar(
                  const SnackBar(content: Text('AI Edit belum tersedia.')),
                ),
                icon: const Icon(Icons.auto_awesome, size: 17),
                label: const Text('AI Edit'),
              ),
            ],
          ),
        ),
        const SizedBox(height: 14),
        Container(
          padding: const EdgeInsets.all(22),
          decoration: BoxDecoration(
            color: Colors.white,
            border: Border.all(color: const Color(0xFFE2E8F0)),
            borderRadius: BorderRadius.circular(12),
            boxShadow: const [
              BoxShadow(
                color: Color(0x120F172A),
                blurRadius: 14,
                offset: Offset(0, 4),
              ),
            ],
          ),
          child: Column(
            children: [
              const Text(
                'BAB III\nPELAKSANAAN PKL',
                textAlign: TextAlign.center,
                style: TextStyle(
                  fontFamily: 'serif',
                  color: Color(0xFF0F172A),
                  fontWeight: FontWeight.w700,
                  height: 1.5,
                ),
              ),
              const SizedBox(height: 15),
              TextField(
                controller: _editor,
                maxLines: null,
                onChanged: (_) {
                  _saveDebounce?.cancel();
                  _saveDebounce = Timer(
                    const Duration(milliseconds: 350),
                    () => store.setReport(_editor.text),
                  );
                },
                style: const TextStyle(
                  fontFamily: 'serif',
                  color: Color(0xFF1E293B),
                  height: 1.6,
                  fontSize: 14,
                ),
                decoration: const InputDecoration(
                  filled: false,
                  hintText: 'Tulis isi laporan di sini…',
                  hintStyle: TextStyle(color: Color(0xFF94A3B8)),
                  border: InputBorder.none,
                ),
              ),
              if (store.journals.isNotEmpty) ...[
                const Divider(color: Color(0xFFCBD5E1)),
                for (final entry in store.journals.take(5))
                  Align(
                    alignment: Alignment.centerLeft,
                    child: Padding(
                      padding: const EdgeInsets.symmetric(vertical: 4),
                      child: Text(
                        '${entry['date']}: ${entry['activity']}',
                        style: const TextStyle(
                          fontFamily: 'serif',
                          color: Color(0xFF334155),
                          fontSize: 12,
                        ),
                      ),
                    ),
                  ),
              ],
            ],
          ),
        ),
        const SizedBox(height: 13),
        Row(
          children: [
            Expanded(
              child: FilledButton.icon(
                onPressed: () => ScaffoldMessenger.of(context).showSnackBar(
                  const SnackBar(
                    content: Text('Ekspor DOCX belum diintegrasikan.'),
                  ),
                ),
                icon: const Icon(Icons.file_download_outlined),
                label: const Text('Word (.docx)'),
              ),
            ),
            const SizedBox(width: 10),
            Expanded(
              child: OutlinedButton.icon(
                onPressed: () => ScaffoldMessenger.of(context).showSnackBar(
                  const SnackBar(content: Text('Ekspor PDF belum diintegrasikan.')),
                ),
                icon: const Icon(Icons.print_outlined),
                label: const Text('PDF'),
              ),
            ),
          ],
        ),
      ],
    );
  }
}

class _JournalForm extends StatefulWidget {
  const _JournalForm();

  @override
  State<_JournalForm> createState() => _JournalFormState();
}

class _JournalFormState extends State<_JournalForm> {
  final _activity = TextEditingController();
  final _attachment = TextEditingController();
  String _status = 'Menunggu Paraf';
  TimeOfDay _start = const TimeOfDay(hour: 8, minute: 0);
  TimeOfDay _end = const TimeOfDay(hour: 16, minute: 0);
  DateTime _date = DateTime.now();

  @override
  void dispose() {
    _activity.dispose();
    _attachment.dispose();
    super.dispose();
  }

  String _time(TimeOfDay value) =>
      '${value.hour.toString().padLeft(2, '0')}:${value.minute.toString().padLeft(2, '0')}';

  @override
  Widget build(BuildContext context) {
    return Padding(
      padding: EdgeInsets.fromLTRB(
        20,
        14,
        20,
        22 + MediaQuery.viewInsetsOf(context).bottom,
      ),
      child: SingleChildScrollView(
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Center(
              child: Container(
                width: 42,
                height: 4,
                decoration: BoxDecoration(
                  color: Theme.of(context).dividerColor,
                  borderRadius: BorderRadius.circular(9),
                ),
              ),
            ),
            const SizedBox(height: 18),
            Text('Catat Jurnal PKL',
                style: Theme.of(context).textTheme.titleLarge),
            const SizedBox(height: 14),
            OutlinedButton.icon(
              onPressed: () async {
                final picked = await showDatePicker(
                  context: context,
                  initialDate: _date,
                  firstDate: DateTime(2010),
                  lastDate: DateTime(2100),
                );
                if (picked != null) setState(() => _date = picked);
              },
              icon: const Icon(Icons.calendar_today_outlined),
              label: Text(_date.toIso8601String().substring(0, 10)),
            ),
            const SizedBox(height: 12),
            TextField(
              controller: _activity,
              maxLines: 4,
              decoration: const InputDecoration(
                labelText: 'Uraian kegiatan',
                hintText: 'Ceritakan aktivitas PKL hari ini',
              ),
            ),
            const SizedBox(height: 12),
            Row(
              children: [
                Expanded(
                  child: OutlinedButton(
                    onPressed: () async {
                      final picked = await showTimePicker(
                        context: context,
                        initialTime: _start,
                      );
                      if (picked != null) setState(() => _start = picked);
                    },
                    child: Text('Masuk ${_time(_start)}'),
                  ),
                ),
                const SizedBox(width: 8),
                Expanded(
                  child: OutlinedButton(
                    onPressed: () async {
                      final picked = await showTimePicker(
                        context: context,
                        initialTime: _end,
                      );
                      if (picked != null) setState(() => _end = picked);
                    },
                    child: Text('Pulang ${_time(_end)}'),
                  ),
                ),
              ],
            ),
            const SizedBox(height: 12),
            DropdownButtonFormField<String>(
              value: _status,
              decoration: const InputDecoration(labelText: 'Status'),
              items: const [
                DropdownMenuItem(
                    value: 'Menunggu Paraf', child: Text('Menunggu Paraf')),
                DropdownMenuItem(value: 'Disetujui', child: Text('Disetujui')),
              ],
              onChanged: (value) {
                if (value != null) setState(() => _status = value);
              },
            ),
            const SizedBox(height: 12),
            TextField(
              controller: _attachment,
              decoration: const InputDecoration(
                labelText: 'Lampiran',
                hintText: 'Contoh: 1 foto (lampiran belum disimpan)',
              ),
            ),
            const SizedBox(height: 16),
            SizedBox(
              width: double.infinity,
              child: FilledButton(
                onPressed: () {
                  final activity = _activity.text.trim();
                  if (activity.isEmpty) {
                    ScaffoldMessenger.of(context).showSnackBar(
                      const SnackBar(content: Text('Uraian kegiatan wajib diisi.')),
                    );
                    return;
                  }
                  Navigator.pop(context, {
                    'date': _date.toIso8601String().substring(0, 10),
                    'activity': activity,
                    'start': _time(_start),
                    'end': _time(_end),
                    'status': _status,
                    'attachment': _attachment.text.trim().isEmpty
                        ? 'Tanpa lampiran'
                        : _attachment.text.trim(),
                  });
                },
                child: const Text('Simpan Jurnal'),
              ),
            ),
          ],
        ),
      ),
    );
  }
}

class _NoteForm extends StatefulWidget {
  const _NoteForm();

  @override
  State<_NoteForm> createState() => _NoteFormState();
}

class _NoteFormState extends State<_NoteForm> {
  final _title = TextEditingController();
  final _body = TextEditingController();
  String _category = 'PKL';
  bool _pinned = false;
  bool _locked = false;

  @override
  void dispose() {
    _title.dispose();
    _body.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    return Padding(
      padding: EdgeInsets.fromLTRB(
        20,
        14,
        20,
        22 + MediaQuery.viewInsetsOf(context).bottom,
      ),
      child: SingleChildScrollView(
        child: Column(
          mainAxisSize: MainAxisSize.min,
          children: [
            Text('Catatan Baru',
                style: Theme.of(context).textTheme.titleLarge),
            const SizedBox(height: 16),
            TextField(
              controller: _title,
              decoration: const InputDecoration(labelText: 'Judul'),
            ),
            const SizedBox(height: 11),
            DropdownButtonFormField<String>(
              value: _category,
              decoration: const InputDecoration(labelText: 'Kategori'),
              items: const [
                DropdownMenuItem(value: 'Ide', child: Text('Ide')),
                DropdownMenuItem(value: 'PKL', child: Text('PKL')),
                DropdownMenuItem(
                    value: 'Checklist', child: Text('Checklist')),
                DropdownMenuItem(value: 'Privat', child: Text('Privat')),
              ],
              onChanged: (value) {
                if (value != null) setState(() => _category = value);
              },
            ),
            const SizedBox(height: 11),
            TextField(
              controller: _body,
              maxLines: 4,
              decoration: InputDecoration(
                labelText: _category == 'Checklist'
                    ? 'Item checklist (satu per baris)'
                    : 'Isi catatan',
              ),
            ),
            SwitchListTile(
              contentPadding: EdgeInsets.zero,
              value: _pinned,
              title: const Text('Sematkan catatan'),
              onChanged: (value) => setState(() => _pinned = value),
            ),
            SwitchListTile(
              contentPadding: EdgeInsets.zero,
              value: _locked,
              title: const Text('Minta PIN saat membuka'),
              onChanged: (value) => setState(() => _locked = value),
            ),
            SizedBox(
              width: double.infinity,
              child: FilledButton(
                onPressed: () {
                  final title = _title.text.trim();
                  final body = _body.text.trim();
                  if (title.isEmpty) {
                    ScaffoldMessenger.of(context).showSnackBar(
                      const SnackBar(content: Text('Judul catatan wajib diisi.')),
                    );
                    return;
                  }
                  final checklist = _category == 'Checklist'
                      ? body
                          .split('\n')
                          .map((item) => item.trim())
                          .where((item) => item.isNotEmpty)
                          .toList()
                      : <String>[];
                  Navigator.pop(context, {
                    'title': title,
                    'body': body,
                    'category': _category,
                    'pinned': _pinned,
                    'locked': _locked,
                    'checklist': checklist,
                    'checked': List<bool>.filled(checklist.length, false),
                  });
                },
                child: const Text('Simpan Catatan'),
              ),
            ),
          ],
        ),
      ),
    );
  }
}

class _VaultPage extends StatefulWidget {
  const _VaultPage({required this.store});

  final VaultStore store;

  @override
  State<_VaultPage> createState() => _VaultPageState();
}

class _VaultPageState extends State<_VaultPage> {
  Future<void> _editProfile() async {
    final profile = widget.store.profile;
    final fields = <String, TextEditingController>{
      'name': TextEditingController(text: profile['name'] as String? ?? ''),
      'studentNumber': TextEditingController(
          text: profile['studentNumber'] as String? ?? ''),
      'institution': TextEditingController(
          text: profile['institution'] as String? ?? ''),
      'company': TextEditingController(
          text: profile['company'] as String? ?? ''),
      'supervisor': TextEditingController(
          text: profile['supervisor'] as String? ?? ''),
      'startDate': TextEditingController(
          text: profile['startDate'] as String? ?? ''),
      'endDate': TextEditingController(text: profile['endDate'] as String? ?? ''),
      'progress': TextEditingController(
          text: '${profile['progress'] as num? ?? 0}'),
    };
    const labels = {
      'name': 'Nama lengkap',
      'studentNumber': 'NIS / NIM',
      'institution': 'Sekolah / Instansi',
      'company': 'Tempat PKL',
      'supervisor': 'Nama pembimbing',
      'startDate': 'Tanggal mulai (YYYY-MM-DD)',
      'endDate': 'Tanggal selesai (YYYY-MM-DD)',
      'progress': 'Progres PKL (%)',
    };
    final result = await showDialog<bool>(
      context: context,
      builder: (dialogContext) => AlertDialog(
        title: const Text('Profil Auto-Fill'),
        content: SizedBox(
          width: 420,
          child: SingleChildScrollView(
            child: Column(
              mainAxisSize: MainAxisSize.min,
              children: [
                for (final entry in fields.entries)
                  Padding(
                    padding: const EdgeInsets.only(bottom: 9),
                    child: TextField(
                      controller: entry.value,
                      keyboardType: entry.key == 'progress'
                          ? TextInputType.number
                          : TextInputType.text,
                      decoration: InputDecoration(
                        labelText: labels[entry.key],
                      ),
                    ),
                  ),
              ],
            ),
          ),
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(dialogContext, false),
            child: const Text('Batal'),
          ),
          FilledButton(
            onPressed: () => Navigator.pop(dialogContext, true),
            child: const Text('Simpan'),
          ),
        ],
      ),
    );
    if (result == true) {
      final updated = {
        for (final entry in fields.entries) entry.key: entry.value.text.trim(),
      };
      updated['progress'] =
          (int.tryParse(fields['progress']!.text) ?? 0).clamp(0, 100);
      try {
        await widget.store.updateProfile(updated);
      } catch (error) {
        _showMessage('Profil gagal disimpan: $error');
      }
    }
    for (final controller in fields.values) {
      controller.dispose();
    }
  }

  Future<void> _addFolder() async {
    final controller = TextEditingController();
    final result = await showDialog<String>(
      context: context,
      builder: (dialogContext) => AlertDialog(
        title: const Text('Folder Baru'),
        content: TextField(
          controller: controller,
          autofocus: true,
          decoration: const InputDecoration(labelText: 'Nama folder'),
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(dialogContext),
            child: const Text('Batal'),
          ),
          FilledButton(
            onPressed: () =>
                Navigator.pop(dialogContext, controller.text.trim()),
            child: const Text('Buat'),
          ),
        ],
      ),
    );
    controller.dispose();
    if (result == null || result.isEmpty) return;
    try {
      await widget.store.addFolder(result);
    } catch (error) {
      _showMessage('$error');
    }
  }

  Future<void> _toggleBiometric(bool value) async {
    if (value) {
      final auth = LocalAuthentication();
      if (!await auth.isDeviceSupported() || !await auth.canCheckBiometrics) {
        _showMessage('Perangkat tidak menyediakan biometrik.');
        return;
      }
    }
    await widget.store.setBiometricEnabled(value);
  }

  void _showMessage(String message) {
    if (!mounted) return;
    ScaffoldMessenger.of(context)
        .showSnackBar(SnackBar(content: Text(message)));
  }

  Future<String?> _passphrase(String title) async {
    final controller = TextEditingController();
    final result = await showDialog<String>(
      context: context,
      builder: (dialogContext) => AlertDialog(
        title: Text(title),
        content: TextField(
          controller: controller,
          obscureText: true,
          autofocus: true,
          decoration: const InputDecoration(
            labelText: 'Passphrase backup (min. 12 karakter)',
          ),
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(dialogContext),
            child: const Text('Batal'),
          ),
          FilledButton(
            onPressed: () => Navigator.pop(dialogContext, controller.text),
            child: const Text('Lanjut'),
          ),
        ],
      ),
    );
    controller.dispose();
    return result;
  }

  Future<void> _backup() async {
    final passphrase = await _passphrase('Buat passphrase backup');
    if (passphrase == null) return;
    try {
      final contents = await widget.store.createBackup(passphrase);
      await _filesChannel.invokeMethod<bool>(
        'saveBackup',
        {'content': contents},
      );
    } on PlatformException catch (error) {
      _showMessage('Backup gagal: ${error.message ?? error.code}');
    } catch (error) {
      _showMessage('Backup gagal: $error');
    }
  }

  Future<void> _restore() async {
    try {
      final contents =
          await _filesChannel.invokeMethod<String>('openBackup');
      if (contents == null) return;
      final passphrase = await _passphrase('Buka backup');
      if (passphrase == null) return;
      await widget.store.restoreBackup(contents, passphrase);
      _showMessage('Backup berhasil dipulihkan.');
    } on PlatformException catch (error) {
      _showMessage('Pemulihan gagal: ${error.message ?? error.code}');
    } catch (error) {
      _showMessage('Pemulihan gagal: $error');
    }
  }

  Future<void> _shareSummary() async {
    final data = widget.store;
    try {
      await _filesChannel.invokeMethod<bool>('shareText', {
        'text':
            'VaultReport AI · ${data.journals.length} jurnal · ${data.notes.length} catatan',
      });
    } on PlatformException catch (error) {
      _showMessage('Bagikan gagal: ${error.message ?? error.code}');
    }
  }

  @override
  Widget build(BuildContext context) {
    final profile = widget.store.profile;
    final fullName = (profile['name'] as String? ?? '').trim();
    final initials = fullName.isEmpty
        ? 'VR'
        : fullName
            .split(RegExp(r'\s+'))
            .take(2)
            .map((part) => part.isEmpty ? '' : part[0].toUpperCase())
            .join();
    final summary = [
      if ((profile['studentNumber'] as String? ?? '').isNotEmpty)
        'NIS/NIM ${profile['studentNumber']}',
      if ((profile['institution'] as String? ?? '').isNotEmpty)
        profile['institution'] as String,
      if ((profile['supervisor'] as String? ?? '').isNotEmpty)
        'Pembimbing ${profile['supervisor']}',
    ].join(' · ');
    return ListView(
      padding: const EdgeInsets.fromLTRB(18, 12, 18, 28),
      children: [
        Card(
          color: const Color(0xFF111827),
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              children: [
                Row(
                  children: [
                    const CircleAvatar(
                      backgroundColor: Color(0xFF064E3B),
                      child: Icon(Icons.fingerprint, color: Color(0xFF6EE7B7)),
                    ),
                    const SizedBox(width: 11),
                    const Expanded(
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          Text('Keamanan Aktif',
                              style: TextStyle(
                                  color: Colors.white,
                                  fontWeight: FontWeight.w700)),
                          SizedBox(height: 3),
                          Text('Offline-First • AES-256-GCM',
                              style: TextStyle(
                                  color: Color(0xFFCBD5E1), fontSize: 11)),
                        ],
                      ),
                    ),
                    Switch(
                      value: widget.store.biometricEnabled,
                      onChanged: _toggleBiometric,
                    ),
                  ],
                ),
                const SizedBox(height: 7),
                const Text(
                  'Data vault disimpan terenkripsi di penyimpanan aman Android.',
                  style: TextStyle(color: Color(0xFFCBD5E1), fontSize: 11),
                ),
              ],
            ),
          ),
        ),
        const SizedBox(height: 12),
        Card(
          child: ListTile(
            onTap: _editProfile,
            leading: CircleAvatar(
              backgroundColor: const Color(0xFFEEF2FF),
              foregroundColor: _indigo,
              child: Text(initials,
                  style: const TextStyle(fontWeight: FontWeight.w800)),
            ),
            title: const Text('Profil Auto-Fill',
                style: TextStyle(fontWeight: FontWeight.w700)),
            subtitle: Text(summary.isEmpty
                ? 'Biodata, NIS/NIM, Instansi, Pembimbing'
                : summary),
            trailing: const Icon(Icons.chevron_right),
          ),
        ),
        const SizedBox(height: 20),
        Row(
          children: [
            const Expanded(child: _SectionTitle('Folder & Data')),
            OutlinedButton.icon(
              onPressed: _addFolder,
              icon: const Icon(Icons.create_new_folder_outlined, size: 18),
              label: const Text('Folder Baru'),
            ),
          ],
        ),
        const SizedBox(height: 10),
        GridView.builder(
          shrinkWrap: true,
          physics: const NeverScrollableScrollPhysics(),
          itemCount: widget.store.folders.length,
          gridDelegate: const SliverGridDelegateWithFixedCrossAxisCount(
            crossAxisCount: 2,
            mainAxisSpacing: 10,
            crossAxisSpacing: 10,
            childAspectRatio: 1.45,
          ),
          itemBuilder: (context, index) {
            final folder = widget.store.folders[index];
            return Card(
              child: InkWell(
                borderRadius: BorderRadius.circular(22),
                onLongPress: () {
                  if (const ['Identitas', 'Sertifikat', 'Dokumentasi', 'Backup']
                      .contains(folder)) {
                    _showMessage('Folder bawaan tidak dapat dihapus.');
                  } else {
                    widget.store.deleteFolder(folder);
                  }
                },
                onTap: () => _showMessage(
                  folder == 'Backup'
                      ? 'Gunakan tombol Backup untuk menyimpan vault .vault.'
                      : 'Folder siap digunakan untuk pengelompokan data.',
                ),
                child: Padding(
                  padding: const EdgeInsets.all(14),
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    mainAxisAlignment: MainAxisAlignment.center,
                    children: [
                      Icon(_folderIcon(folder), color: _indigo),
                      const SizedBox(height: 11),
                      Text(folder,
                          style: const TextStyle(fontWeight: FontWeight.w700)),
                      const SizedBox(height: 3),
                      Text(
                        folder == 'Backup' ? 'Terenkripsi' : 'Folder lokal',
                        style: TextStyle(
                            color: Theme.of(context).hintColor, fontSize: 11),
                      ),
                    ],
                  ),
                ),
              ),
            );
          },
        ),
        const SizedBox(height: 16),
        Row(
          children: [
            Expanded(
              child: OutlinedButton.icon(
                onPressed: _backup,
                icon: const Icon(Icons.download_outlined),
                label: const Text('Backup (.vault)'),
              ),
            ),
            const SizedBox(width: 10),
            Expanded(
              child: FilledButton.icon(
                onPressed: _restore,
                icon: const Icon(Icons.restore),
                label: const Text('Pulihkan'),
              ),
            ),
          ],
        ),
        const SizedBox(height: 9),
        OutlinedButton.icon(
          onPressed: _shareSummary,
          icon: const Icon(Icons.share_outlined),
          label: const Text('Bagikan ringkasan'),
        ),
        const SizedBox(height: 8),
        Text(
          'Tekan lama folder buatan sendiri untuk menghapus.',
          style: TextStyle(color: Theme.of(context).hintColor, fontSize: 11),
        ),
      ],
    );
  }
}

class _QuickActionCard extends StatelessWidget {
  const _QuickActionCard({
    required this.title,
    required this.icon,
    required this.color,
    required this.background,
    required this.onTap,
  });

  final String title;
  final IconData icon;
  final Color color;
  final Color background;
  final VoidCallback onTap;

  @override
  Widget build(BuildContext context) => Card(
        child: InkWell(
          borderRadius: BorderRadius.circular(22),
          onTap: onTap,
          child: Padding(
            padding: const EdgeInsets.all(14),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              mainAxisAlignment: MainAxisAlignment.spaceBetween,
              children: [
                CircleAvatar(
                  radius: 17,
                  backgroundColor: background,
                  child: Icon(icon, size: 18, color: color),
                ),
                Text(title,
                    style: const TextStyle(fontWeight: FontWeight.w700)),
              ],
            ),
          ),
        ),
      );
}

IconData _folderIcon(String folder) => switch (folder) {
      'Identitas' => Icons.badge_outlined,
      'Sertifikat' => Icons.workspace_premium_outlined,
      'Dokumentasi' => Icons.photo_library_outlined,
      'Backup' => Icons.backup_outlined,
      _ => Icons.folder_outlined,
    };

class _RecentRow extends StatelessWidget {
  const _RecentRow({
    required this.icon,
    required this.title,
    required this.subtitle,
  });

  final IconData icon;
  final String title;
  final String subtitle;

  @override
  Widget build(BuildContext context) => Padding(
        padding: const EdgeInsets.symmetric(vertical: 9),
        child: Row(
          children: [
            _IconTile(
              icon: icon,
              color: _indigo,
              background: const Color(0xFFEEF2FF),
            ),
            const SizedBox(width: 11),
            Expanded(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text(title,
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: const TextStyle(fontWeight: FontWeight.w700)),
                  const SizedBox(height: 3),
                  Text(subtitle,
                      style: TextStyle(
                          color: Theme.of(context).hintColor, fontSize: 11)),
                ],
              ),
            ),
          ],
        ),
      );
}

class _IconTile extends StatelessWidget {
  const _IconTile({
    required this.icon,
    required this.color,
    required this.background,
  });

  final IconData icon;
  final Color color;
  final Color background;

  @override
  Widget build(BuildContext context) => Container(
        width: 40,
        height: 40,
        decoration: BoxDecoration(
          color: background,
          borderRadius: BorderRadius.circular(13),
        ),
        child: Icon(icon, size: 19, color: color),
      );
}

class _SectionTitle extends StatelessWidget {
  const _SectionTitle(this.title);

  final String title;

  @override
  Widget build(BuildContext context) => Text(
        title,
        style: Theme.of(context).textTheme.titleMedium?.copyWith(
              fontWeight: FontWeight.w800,
            ),
      );
}

class _GlassLabel extends StatelessWidget {
  const _GlassLabel(this.label);

  final String label;

  @override
  Widget build(BuildContext context) => Container(
        padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 5),
        decoration: BoxDecoration(
          color: Colors.white.withValues(alpha: .2),
          borderRadius: BorderRadius.circular(20),
        ),
        child: Text(
          label,
          style: const TextStyle(
            color: Colors.white,
            fontSize: 9,
            fontWeight: FontWeight.w700,
            letterSpacing: .8,
          ),
        ),
      );
}

class _StatusPill extends StatelessWidget {
  const _StatusPill({
    required this.label,
    required this.icon,
    required this.color,
  });

  final String label;
  final IconData icon;
  final Color color;

  @override
  Widget build(BuildContext context) => Container(
        padding: const EdgeInsets.symmetric(horizontal: 9, vertical: 6),
        decoration: BoxDecoration(
          color: color.withValues(alpha: .1),
          borderRadius: BorderRadius.circular(20),
          border: Border.all(color: color.withValues(alpha: .22)),
        ),
        child: Row(
          mainAxisSize: MainAxisSize.min,
          children: [
            Icon(icon, size: 13, color: color),
            const SizedBox(width: 4),
            Text(
              label,
              style: TextStyle(
                color: color,
                fontSize: 10,
                fontWeight: FontWeight.w700,
              ),
            ),
          ],
        ),
      );
}

class _CategoryPill extends StatelessWidget {
  const _CategoryPill(this.label);

  final String label;

  @override
  Widget build(BuildContext context) => Container(
        padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 4),
        decoration: BoxDecoration(
          color: Theme.of(context).colorScheme.secondaryContainer,
          borderRadius: BorderRadius.circular(20),
        ),
        child: Text(label, style: const TextStyle(fontSize: 10)),
      );
}

class _EmptyCard extends StatelessWidget {
  const _EmptyCard({
    required this.icon,
    required this.title,
    required this.detail,
  });

  final IconData icon;
  final String title;
  final String detail;

  @override
  Widget build(BuildContext context) => Card(
        child: Padding(
          padding: const EdgeInsets.all(22),
          child: Column(
            children: [
              Icon(icon, size: 30, color: Theme.of(context).hintColor),
              const SizedBox(height: 10),
              Text(title, style: const TextStyle(fontWeight: FontWeight.w700)),
              const SizedBox(height: 4),
              Text(
                detail,
                textAlign: TextAlign.center,
                style:
                    TextStyle(color: Theme.of(context).hintColor, fontSize: 12),
              ),
            ],
          ),
        ),
      );
}

class _FormatButton extends StatelessWidget {
  const _FormatButton({
    required this.label,
    required this.onTap,
    this.italic = false,
    this.underline = false,
  });

  final String label;
  final VoidCallback onTap;
  final bool italic;
  final bool underline;

  @override
  Widget build(BuildContext context) => TextButton(
        onPressed: onTap,
        child: Text(
          label,
          style: TextStyle(
            fontWeight: FontWeight.w800,
            fontStyle: italic ? FontStyle.italic : null,
            decoration: underline ? TextDecoration.underline : null,
          ),
        ),
      );
}

class _DialogField extends StatelessWidget {
  const _DialogField({
    required this.controller,
    required this.label,
    this.keyboardType,
  });

  final TextEditingController controller;
  final String label;
  final TextInputType? keyboardType;

  @override
  Widget build(BuildContext context) => TextField(
        controller: controller,
        keyboardType: keyboardType,
        decoration: InputDecoration(labelText: label),
      );
}

class _InfoButton extends StatelessWidget {
  const _InfoButton({
    required this.label,
    required this.icon,
    required this.onPressed,
  });

  final String label;
  final IconData icon;
  final VoidCallback onPressed;

  @override
  Widget build(BuildContext context) => OutlinedButton.icon(
        onPressed: onPressed,
        icon: Icon(icon),
        label: Text(label),
      );
}

Future<String?> _requestPin(BuildContext context) async {
  final controller = TextEditingController();
  final value = await showDialog<String>(
    context: context,
    builder: (dialogContext) => AlertDialog(
      title: const Text('Verifikasi PIN'),
      content: TextField(
        controller: controller,
        obscureText: true,
        autofocus: true,
        keyboardType: TextInputType.number,
        inputFormatters: [
          FilteringTextInputFormatter.digitsOnly,
          LengthLimitingTextInputFormatter(6),
        ],
        decoration: const InputDecoration(labelText: 'PIN 6 digit'),
      ),
      actions: [
        TextButton(
          onPressed: () => Navigator.pop(dialogContext),
          child: const Text('Batal'),
        ),
        FilledButton(
          onPressed: () => Navigator.pop(dialogContext, controller.text),
          child: const Text('Verifikasi'),
        ),
      ],
    ),
  );
  controller.dispose();
  return value;
}

String _dateText(String value) {
  final date = DateTime.tryParse(value);
  if (date == null) return value;
  const weekdays = [
    'Senin',
    'Selasa',
    'Rabu',
    'Kamis',
    'Jumat',
    'Sabtu',
    'Minggu',
  ];
  const months = [
    'Jan',
    'Feb',
    'Mar',
    'Apr',
    'Mei',
    'Jun',
    'Jul',
    'Agu',
    'Sep',
    'Okt',
    'Nov',
    'Des',
  ];
  return '${weekdays[date.weekday - 1]}, ${date.day} ${months[date.month - 1]} ${date.year}';
}
