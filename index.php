<?php
$page = 'index.php';

ini_set('session.gc_maxlifetime', '43200');
session_set_cookie_params([
    'lifetime' => 0,
    'path' => '/',
    'secure' => false,
    'httponly' => true,
    'samesite' => 'Strict',
]);
session_start();

require __DIR__ . '/config.php';

if (isset($_GET['logout'])) {
    $_SESSION = [];
    $params = session_get_cookie_params();
    setcookie(session_name(), '', [
        'expires' => time() - 42000,
        'path' => $params['path'] !== '' ? $params['path'] : '/',
        'domain' => $params['domain'],
        'secure' => (bool) $params['secure'],
        'httponly' => true,
        'samesite' => ($params['samesite'] ?? '') !== '' ? $params['samesite'] : 'Strict',
    ]);
    session_destroy();
    header('Location: ' . $page);
    exit;
}

function notesDir(): string
{
    $dir = __DIR__ . DIRECTORY_SEPARATOR . 'notes';
    if (!is_dir($dir)) {
        mkdir($dir, 0775, true);
    }

    return $dir;
}

function noteHash(string $login, string $password): string
{
    return md5($login . NOTE_SALT . $password);
}

function noteKey(string $login, string $password): string
{
    return hash('sha256', $login . NOTE_SALT . $password, true);
}

function noteWrapSecret(): ?string
{
    static $secret = false;
    if ($secret !== false) {
        return $secret;
    }

    if (defined('NOTE_WRAP') && is_string(NOTE_WRAP) && preg_match('/^[a-f0-9]{64}$/', NOTE_WRAP)) {
        $raw = hex2bin(NOTE_WRAP);
        $secret = $raw !== false && strlen($raw) === 32 ? $raw : null;
        return $secret;
    }

    $raw = random_bytes(32);
    $path = __DIR__ . DIRECTORY_SEPARATOR . 'config.php';
    $existing = is_file($path) ? file_get_contents($path) : false;
    if (!is_string($existing) || preg_match('/const\s+NOTE_WRAP\b/', $existing)) {
        $secret = null;
        return null;
    }
    $updated = rtrim($existing) . "\nconst NOTE_WRAP = '" . bin2hex($raw) . "';\n";
    if (file_put_contents($path, $updated, LOCK_EX) === false) {
        $secret = null;
        return null;
    }

    $secret = $raw;
    return $secret;
}

function wrapNoteKey(string $key): ?string
{
    $secret = noteWrapSecret();
    if ($secret === null || strlen($key) !== 32) {
        return null;
    }

    $iv = random_bytes(12);
    $tag = '';
    $encrypted = openssl_encrypt($key, 'aes-256-gcm', $secret, OPENSSL_RAW_DATA, $iv, $tag, '', 16);
    if ($encrypted === false || strlen($tag) !== 16) {
        return null;
    }

    return base64_encode('W1' . $iv . $tag . $encrypted);
}

function sessionNoteKey(): ?string
{
    $encoded = $_SESSION['note_key'] ?? '';
    if (!is_string($encoded) || $encoded === '') {
        return null;
    }

    $packed = base64_decode($encoded, true);
    if ($packed === false) {
        return null;
    }

    if (strlen($packed) === 32) {
        $wrapped = wrapNoteKey($packed);
        if ($wrapped === null) {
            unset($_SESSION['note_key']);
            return null;
        }
        $_SESSION['note_key'] = $wrapped;
        return $packed;
    }

    $secret = noteWrapSecret();
    if ($secret === null || !str_starts_with($packed, 'W1') || strlen($packed) < 62) {
        return null;
    }

    $key = openssl_decrypt(substr($packed, 30), 'aes-256-gcm', $secret, OPENSSL_RAW_DATA, substr($packed, 2, 12), substr($packed, 14, 16));

    return is_string($key) && strlen($key) === 32 ? $key : null;
}

function listNotes(string $hash): array
{
    if (!preg_match('/^[a-f0-9]{32}$/', $hash)) {
        return [];
    }

    $files = glob(notesDir() . DIRECTORY_SEPARATOR . $hash . '_*.txt') ?: [];
    $items = [];

    foreach ($files as $path) {
        $name = basename($path);
        if (!preg_match('/^' . $hash . '_(\d{14})\.txt$/', $name, $matches)) {
            continue;
        }
        $items[] = ['name' => $name, 'stamp' => $matches[1]];
    }

    usort($items, static function (array $a, array $b): int {
        return strcmp($b['stamp'], $a['stamp']);
    });

    return $items;
}

function latestNote(string $hash): ?string
{
    $items = listNotes($hash);

    return $items[0]['name'] ?? null;
}

function formatNoteStamp(string $stamp): string
{
    $date = DateTime::createFromFormat('YmdHis', $stamp);

    return $date ? $date->format('d.m.Y H:i:s') : $stamp;
}

function decryptGzip(string|false $gzipped): ?string
{
    if ($gzipped === false) {
        return null;
    }

    $content = gzdecode($gzipped);

    return $content === false ? null : $content;
}

function decryptNoteGcm(string $key, string $payload): ?string
{
    $iv = substr($payload, 4, 12);
    $tag = substr($payload, 16, 16);
    $encrypted = substr($payload, 32);

    return decryptGzip(openssl_decrypt($encrypted, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $iv, $tag));
}

function sealNote(string $key, string $content): ?string
{
    $gzipped = gzencode($content, 9);
    if ($gzipped === false) {
        return null;
    }

    $iv = random_bytes(12);
    $tag = '';
    $encrypted = openssl_encrypt($gzipped, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $iv, $tag, '', 16);
    if ($encrypted === false || strlen($tag) !== 16) {
        return null;
    }

    return 'NGZ2' . $iv . $tag . $encrypted;
}

function openNote(string $key, string $payload): string
{
    if (str_starts_with($payload, 'NGZ2') && strlen($payload) >= 32) {
        return decryptNoteGcm($key, $payload) ?? '';
    }

    return '';
}

function storeNote(string $hash, string $packed): ?string
{
    $moment = time();
    for ($offset = 0; $offset < 5; $offset++) {
        $name = $hash . '_' . date('YmdHis', $moment + $offset) . '.txt';
        $path = notesDir() . DIRECTORY_SEPARATOR . $name;
        if (!is_file($path) && file_put_contents($path, $packed) !== false) {
            return $name;
        }
    }

    $name = $hash . '_' . date('YmdHis') . '.txt';
    $path = notesDir() . DIRECTORY_SEPARATOR . $name;
    if (file_put_contents($path, $packed) === false) {
        return null;
    }

    return $name;
}

function csrfToken(): string
{
    $token = $_SESSION['csrf'] ?? '';
    if (!is_string($token) || strlen($token) !== 64) {
        $token = bin2hex(random_bytes(32));
        $_SESSION['csrf'] = $token;
    }

    return $token;
}

function csrfValid(mixed $token): bool
{
    $expected = $_SESSION['csrf'] ?? '';

    return is_string($token) && is_string($expected) && $expected !== '' && hash_equals($expected, $token);
}

function normalizeUrl(string $value): string
{
    $value = html_entity_decode($value, ENT_QUOTES | ENT_HTML5, 'UTF-8');
    $value = str_replace("\0", '', $value);

    return preg_replace('/[\x00-\x20]+/u', '', $value) ?? $value;
}

function isEmbeddedImage(string $value): bool
{
    return (bool) preg_match('#^data:image/(png|jpe?g|gif|webp);base64,[a-z0-9+/=]+$#i', normalizeUrl($value));
}

function isDangerousUrl(string $value): bool
{
    return (bool) preg_match('/^(javascript|data):/i', normalizeUrl($value));
}

function styleHasDangerousUrl(string $value): bool
{
    $value = html_entity_decode($value, ENT_QUOTES | ENT_HTML5, 'UTF-8');
    $value = str_replace("\0", '', $value);

    return (bool) preg_match('/(javascript|data)\s*:/i', $value);
}

function sanitizeNoteHtml(string $html): ?string
{
    if ($html === '') {
        return '';
    }

    $document = new DOMDocument();
    $previous = libxml_use_internal_errors(true);
    $loaded = $document->loadHTML(
        '<?xml encoding="UTF-8"><body>' . $html . '</body>',
        LIBXML_HTML_NOIMPLIED | LIBXML_HTML_NODEFDTD
    );
    libxml_clear_errors();
    libxml_use_internal_errors($previous);
    if ($loaded === false) {
        return null;
    }

    $removeTags = [];
    foreach (['script', 'iframe', 'object'] as $tag) {
        foreach ($document->getElementsByTagName($tag) as $node) {
            $removeTags[] = $node;
        }
    }
    foreach ($removeTags as $node) {
        $node->parentNode?->removeChild($node);
    }

    $urlNames = ['href', 'src', 'action', 'formaction', 'poster', 'background', 'cite'];
    foreach ($document->getElementsByTagName('*') as $node) {
        if (!$node instanceof DOMElement || !$node->hasAttributes()) {
            continue;
        }
        $removeAttrs = [];
        foreach ($node->attributes as $attr) {
            $name = strtolower($attr->nodeName);
            $local = strtolower($attr->localName);
            if (str_starts_with($name, 'on') || str_starts_with($local, 'on')) {
                $removeAttrs[] = $attr->nodeName;
                continue;
            }
            $embeddedImage = $local === 'src' && strtolower($node->tagName) === 'img' && isEmbeddedImage($attr->value);
            if (in_array($local, $urlNames, true) && !$embeddedImage && isDangerousUrl($attr->value)) {
                $removeAttrs[] = $attr->nodeName;
                continue;
            }
            if ($local === 'style' && styleHasDangerousUrl($attr->value)) {
                $removeAttrs[] = $attr->nodeName;
            }
        }
        foreach ($removeAttrs as $attrName) {
            $node->removeAttribute($attrName);
        }
    }

    $body = $document->getElementsByTagName('body')->item(0);
    if ($body === null) {
        return null;
    }

    $clean = '';
    foreach ($body->childNodes as $child) {
        $clean .= $document->saveHTML($child);
    }

    return $clean;
}

function sessionNotePath(): ?string
{
    $hash = $_SESSION['note_hash'] ?? '';
    $name = $_SESSION['note_file'] ?? '';
    if (!is_string($hash) || !is_string($name) || !preg_match('/^[a-f0-9]{32}$/', $hash)) {
        return null;
    }
    if (!preg_match('/^' . $hash . '_\d{14}\.txt$/', $name)) {
        return null;
    }

    $path = notesDir() . DIRECTORY_SEPARATOR . $name;
    return is_file($path) ? $path : null;
}

function editorIsOpen(): bool
{
    $hash = $_SESSION['note_hash'] ?? '';
    $key = sessionNoteKey();

    return $key !== null && is_string($hash) && preg_match('/^[a-f0-9]{32}$/', $hash);
}

if (isset($_GET['alive'])) {
    $alive = editorIsOpen();
    if ($alive) {
        $_SESSION['seen'] = time();
    }
    header('Content-Type: application/json; charset=UTF-8');
    header('Cache-Control: no-store');
    echo json_encode(['ok' => $alive]);
    exit;
}

$error = '';
$loginValue = '';
$saveError = '';
$draftContent = null;

if (isset($_GET['open'])) {
    $hash = $_SESSION['note_hash'] ?? '';
    if (!is_string($hash) || !preg_match('/^[a-f0-9]{32}$/', $hash)) {
        header('Location: ' . $page);
        exit;
    }

    $stamp = $_GET['open'];
    if (is_string($stamp) && preg_match('/^\d{14}$/', $stamp)) {
        $name = $hash . '_' . $stamp . '.txt';
        $path = notesDir() . DIRECTORY_SEPARATOR . $name;
        if (is_file($path)) {
            $_SESSION['note_file'] = $name;
        }
    }

    $_SESSION['history_open'] = true;
    header('Location: ' . $page . '?history');
    exit;
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $action = $_POST['action'] ?? '';

    if ($action === 'login') {
        $loginValue = trim($_POST['login'] ?? '');
        $password = $_POST['password'] ?? '';

        if ($loginValue === '' && $password === '') {
            $error = 'Введите логин или пароль.';
        } else {
            $hash = noteHash($loginValue, $password);
            $rawKey = noteKey($loginValue, $password);
            $wrappedKey = wrapNoteKey($rawKey);
            if ($wrappedKey === null) {
                $error = 'Не удалось открыть блокнот.';
            } else {
                $name = latestNote($hash);
                session_regenerate_id(true);
                $_SESSION['login'] = $loginValue;
                $_SESSION['note_hash'] = $hash;
                $_SESSION['note_key'] = $wrappedKey;
                if ($name !== null) {
                    $_SESSION['note_file'] = $name;
                } else {
                    unset($_SESSION['note_file']);
                }
                header('Location: ' . $page);
                exit;
            }
        }
    } elseif ($action === 'delete') {
        $hash = $_SESSION['note_hash'] ?? '';
        if (!is_string($hash) || !preg_match('/^[a-f0-9]{32}$/', $hash)) {
            header('Location: ' . $page);
            exit;
        }

        $stamp = $_POST['stamp'] ?? '';
        if (csrfValid($_POST['csrf'] ?? null) && is_string($stamp) && preg_match('/^\d{14}$/', $stamp)) {
            $name = $hash . '_' . $stamp . '.txt';
            $path = notesDir() . DIRECTORY_SEPARATOR . $name;
            if (is_file($path)) {
                unlink($path);
            }
            if (($_SESSION['note_file'] ?? '') === $name) {
                unset($_SESSION['note_file']);
            }
        }

        $_SESSION['history_open'] = true;
        header('Location: ' . $page . '?history');
        exit;
    } elseif ($action === 'save') {
        $hash = $_SESSION['note_hash'] ?? '';
        $key = sessionNoteKey();
        if ($key === null || !is_string($hash) || !preg_match('/^[a-f0-9]{32}$/', $hash)) {
            header('Location: ' . $page);
            exit;
        }

        $content = $_POST['content'] ?? '';
        if (!is_string($content)) {
            $content = '';
        }
        $clean = sanitizeNoteHtml($content);
        $packed = $clean === null ? null : sealNote($key, $clean);
        if ($clean === null || $packed === null) {
            $saveError = 'Не удалось сохранить заметку.';
            $draftContent = $content;
        } elseif (strlen($packed) > NOTE_MAX_BYTES) {
            $saveError = 'Заметка больше 1 МБ.';
            $draftContent = $content;
        } else {
            $name = storeNote($hash, $packed);
            if ($name === null) {
                $saveError = 'Не удалось сохранить заметку.';
                $draftContent = $content;
            } else {
                $_SESSION['note_file'] = $name;
                $_SESSION['saved'] = true;
                header('Location: ' . $page . (isset($_GET['history']) ? '?history' : ''));
                exit;
            }
        }
    }
}

if (isset($_SESSION['note_file']) && sessionNotePath() === null) {
    unset($_SESSION['note_file']);
}

$notePath = sessionNotePath();
$sessionHash = $_SESSION['note_hash'] ?? '';
$sessionKey = sessionNoteKey();
$isEditor = $sessionKey !== null && is_string($sessionHash) && preg_match('/^[a-f0-9]{32}$/', $sessionHash);
$content = $draftContent !== null
    ? $draftContent
    : ($notePath !== null && $sessionKey !== null ? openNote($sessionKey, (string) file_get_contents($notePath)) : '');
$csrf = $isEditor ? csrfToken() : '';
$displayLogin = $isEditor ? (string) ($_SESSION['login'] ?? '') : '';
$currentName = $isEditor ? (string) ($_SESSION['note_file'] ?? '') : '';
$showHistory = $isEditor && isset($_GET['history']);
$historyOpen = $showHistory && !empty($_SESSION['history_open']);
$versions = $isEditor ? listNotes((string) ($_SESSION['note_hash'] ?? '')) : [];
$saved = false;
if ($isEditor && !empty($_SESSION['saved'])) {
    $saved = true;
    unset($_SESSION['saved']);
}
?>
<!DOCTYPE html>
<html lang="ru">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title><?= $isEditor ? 'Заметка — Notepad' : 'Вход — Notepad' ?></title>
    <link rel="icon" href="favicon.svg" type="image/svg+xml">
    <link href="vendor/bootstrap/css/bootstrap.min.css" rel="stylesheet">
    <link href="vendor/bootstrap-icons/bootstrap-icons.min.css" rel="stylesheet">
    <?php if ($isEditor): ?>
        <link href="vendor/summernote/summernote-bs5.min.css" rel="stylesheet">
    <?php endif; ?>
    <link href="style.css?v=<?= filemtime(__DIR__ . '/style.css') ?>" rel="stylesheet">
</head>
<body class="<?= $isEditor ? 'page-editor' : 'page-login' ?>">
<?php if ($isEditor): ?>
    <main class="container-fluid px-3">
        <div class="editor-layout">
            <div class="card editor-card<?= $historyOpen ? ' is-history-open' : '' ?>">
            <?php if ($showHistory): ?>
            <button
                type="button"
                class="history-tab"
                aria-label="История"
                aria-controls="history-drawer"
                aria-expanded="<?= $historyOpen ? 'true' : 'false' ?>"
            >
                <i class="bi bi-clock-history"></i>
            </button>
            <aside id="history-drawer" class="history-drawer" aria-hidden="<?= $historyOpen ? 'false' : 'true' ?>">
                <div class="history-drawer-list">
                    <?php if ($versions === []): ?>
                        <p class="text-secondary small mb-0 px-2 py-1">Нет сохранений</p>
                    <?php else: ?>
                        <?php foreach ($versions as $version): ?>
                            <div class="history-row<?= $version['name'] === $currentName ? ' is-active' : '' ?>">
                                <a
                                    class="history-item"
                                    href="<?= $page ?>?open=<?= htmlspecialchars($version['stamp'], ENT_QUOTES, 'UTF-8') ?>"
                                    <?= $version['name'] === $currentName ? 'aria-current="true"' : '' ?>
                                ><?= htmlspecialchars(formatNoteStamp($version['stamp']), ENT_QUOTES, 'UTF-8') ?></a>
                                <form class="history-delete-form" action="<?= $page ?>?history" method="post">
                                    <input type="hidden" name="action" value="delete">
                                    <input type="hidden" name="stamp" value="<?= htmlspecialchars($version['stamp'], ENT_QUOTES, 'UTF-8') ?>">
                                    <input type="hidden" name="csrf" value="<?= htmlspecialchars($csrf, ENT_QUOTES, 'UTF-8') ?>">
                                    <button type="submit" class="history-delete" aria-label="Удалить">
                                        <i class="bi bi-trash"></i>
                                    </button>
                                </form>
                            </div>
                        <?php endforeach; ?>
                    <?php endif; ?>
                </div>
            </aside>
            <?php endif; ?>
            <div class="card-body p-4">
                <div class="d-flex flex-wrap align-items-center justify-content-between gap-3 mb-3">
                    <div class="d-flex align-items-center gap-3">
                        <div class="brand-mark brand-mark-sm">
                            <i class="bi bi-journal-text"></i>
                        </div>
                        <div>
                            <h1 class="h4 mb-0 fw-semibold">Notepad</h1>
                            <p class="text-secondary mb-0 small"><?= htmlspecialchars($displayLogin, ENT_QUOTES, 'UTF-8') ?></p>
                        </div>
                    </div>
                    <div class="editor-actions d-flex flex-wrap align-items-center gap-2">
                        <button type="submit" form="note-form" class="btn btn-login" id="save-note">
                            <i class="bi bi-check2 me-1"></i>
                            Сохранить
                        </button>
                        <a class="btn btn-outline-secondary" href="<?= $page ?>?logout=1">Выйти</a>
                    </div>
                </div>

                <div class="editor-status">
                    <span class="status-placeholder">Режим редактирования</span>
                    <span id="unsaved-note" class="unsaved-flag" hidden>
                        <span class="unsaved-dot" aria-hidden="true"></span>
                        изменения не сохранены
                    </span>
                    <?php if ($saved): ?>
                        <div class="alert alert-success" role="alert">Заметка сохранена.</div>
                    <?php endif; ?>
                    <?php if ($saveError !== ''): ?>
                        <div class="alert alert-danger" role="alert"><?= htmlspecialchars($saveError, ENT_QUOTES, 'UTF-8') ?></div>
                    <?php endif; ?>
                    <div id="session-expired" class="session-expired" hidden>
                        <p class="session-expired-text">Сессия закончилась. После входа можно показать эти изменения.</p>
                        <a class="btn btn-outline-secondary btn-sm" id="session-login" href="<?= $page ?>?logout=1">Войти</a>
                    </div>
                    <div id="draft-offer" class="session-expired" hidden>
                        <p class="session-expired-text" id="draft-offer-text">Показать последние не сохраненные изменения?</p>
                        <div class="session-expired-actions">
                            <button type="button" class="btn btn-login btn-sm" id="draft-show">Показать</button>
                            <button type="button" class="btn btn-outline-secondary btn-sm" id="draft-dismiss">Последнее сохранение</button>
                        </div>
                    </div>
                </div>

                <form id="note-form" action="<?= $page ?><?= $showHistory ? '?history' : '' ?>" method="post">
                    <input type="hidden" name="action" value="save">
                    <textarea id="note" name="content"><?= htmlspecialchars($content, ENT_QUOTES, 'UTF-8') ?></textarea>
                </form>
            </div>
        </div>
        
        </div>
    </main>
    <script src="vendor/jquery/jquery.min.js"></script>
    <script src="vendor/bootstrap/js/bootstrap.bundle.min.js"></script>
    <script src="vendor/summernote/summernote-bs5.min.js"></script>
    <script src="vendor/summernote/lang/summernote-ru-RU.min.js"></script>
    <script src="vendor/summernote/bootstrap5-jquery.js"></script>
    <script>
        $('#note').summernote({
            lang: 'ru-RU',
            height: 420,
            placeholder: 'Текст заметки'
        });

        var historyTab = document.querySelector('.history-tab');
        var editorCard = document.querySelector('.editor-card');
        var historyDrawer = document.getElementById('history-drawer');
        if (historyTab && historyDrawer) {
            historyTab.addEventListener('click', function () {
                var open = editorCard.classList.toggle('is-history-open');
                historyTab.setAttribute('aria-expanded', open ? 'true' : 'false');
                historyDrawer.setAttribute('aria-hidden', open ? 'false' : 'true');
            });
        }

        var noteForm = document.getElementById('note-form');
        var sessionExpired = document.getElementById('session-expired');
        var draftOffer = document.getElementById('draft-offer');
        var aliveUrl = noteForm.getAttribute('action').split('?')[0] + '?alive=1';
        var draftKey = 'notepad-draft';
        var draftLifetime = 4 * 60 * 60 * 1000;
        var saveReady = false;

        function noteCode() {
            return $('#note').summernote('code');
        }

        var savedNote = noteCode();

        function plainNote(html) {
            var box = document.createElement('div');
            box.innerHTML = html || '';
            return (box.textContent || '').replace(/\u00a0/g, ' ').trim();
        }

        function rememberDraft() {
            try {
                var savedAt = Date.now();
                var raw = sessionStorage.getItem(draftKey);
                if (raw) {
                    try {
                        var current = JSON.parse(raw);
                        if (current && typeof current.savedAt === 'number' && Date.now() - current.savedAt <= draftLifetime) {
                            savedAt = current.savedAt;
                        }
                    } catch (error) {
                        savedAt = Date.now();
                    }
                }
                sessionStorage.setItem(draftKey, JSON.stringify({
                    html: noteCode(),
                    savedAt: savedAt
                }));
            } catch (error) {
                return;
            }
        }

        function forgetDraft() {
            try {
                sessionStorage.removeItem(draftKey);
            } catch (error) {
                return;
            }
        }

        function draftRecord() {
            try {
                var raw = sessionStorage.getItem(draftKey);
                if (raw === null) {
                    return null;
                }
                var record = JSON.parse(raw);
                if (!record || typeof record.html !== 'string' || typeof record.savedAt !== 'number' || Date.now() - record.savedAt > draftLifetime) {
                    forgetDraft();
                    return null;
                }
                return record;
            } catch (error) {
                forgetDraft();
                return null;
            }
        }

        function storedDraft() {
            var record = draftRecord();
            return record ? record.html : null;
        }

        function offerDraft() {
            var record = draftRecord();
            if (record === null) {
                return;
            }
            if (plainNote(record.html) === plainNote(noteCode())) {
                forgetDraft();
                return;
            }
            draftOffer.hidden = false;
        }

        function markSessionLost() {
            rememberDraft();
            sessionExpired.hidden = false;
        }

        function sessionOpen() {
            return fetch(aliveUrl, {credentials: 'same-origin', cache: 'no-store'})
                .then(function (response) { return response.json(); })
                .then(function (data) { return !!(data && data.ok); })
                .catch(function () { return null; });
        }

        function watchSession() {
            sessionOpen().then(function (ok) {
                if (ok === false) {
                    markSessionLost();
                }
            });
        }

        offerDraft();
        watchSession();
        setInterval(watchSession, 240000);
        document.addEventListener('visibilitychange', function () {
            if (document.visibilityState === 'visible') {
                watchSession();
            }
        });
        noteForm.addEventListener('submit', function (event) {
            if (saveReady) {
                leaveQuietly = true;
                saveReady = false;
                return;
            }
            event.preventDefault();
            sessionOpen().then(function (ok) {
                if (ok === false) {
                    markSessionLost();
                    return;
                }
                if (ok !== true) {
                    return;
                }
                saveReady = true;
                if (typeof noteForm.requestSubmit === 'function') {
                    noteForm.requestSubmit();
                    return;
                }
                $('#note').val(noteCode());
                noteForm.submit();
            });
        });

        var unsavedNote = document.getElementById('unsaved-note');
        var leaveQuietly = false;

        function noteIsDirty() {
            return plainNote(noteCode()) !== plainNote(savedNote);
        }

        function refreshUnsaved() {
            var dirty = noteIsDirty();
            unsavedNote.hidden = !dirty;
        }

        $('#note').on('summernote.change', refreshUnsaved);
        document.addEventListener('keydown', function (event) {
            if ((event.ctrlKey || event.metaKey) && (event.key === 's' || event.key === 'S')) {
                event.preventDefault();
                if (typeof noteForm.requestSubmit === 'function') {
                    noteForm.requestSubmit();
                    return;
                }
                noteForm.dispatchEvent(new Event('submit', {cancelable: true, bubbles: true}));
            }
        });
        window.addEventListener('beforeunload', function (event) {
            if (leaveQuietly || !noteIsDirty()) {
                return;
            }
            event.preventDefault();
            event.returnValue = '';
        });
        document.getElementById('session-login').addEventListener('click', function () {
            rememberDraft();
            leaveQuietly = true;
        });

        document.getElementById('draft-show').addEventListener('click', function () {
            var draft = storedDraft();
            if (draft !== null) {
                $('#note').summernote('code', draft);
            }
            draftOffer.hidden = true;
            refreshUnsaved();
        });

        document.getElementById('draft-dismiss').addEventListener('click', function () {
            $('#note').summernote('code', savedNote);
            forgetDraft();
            draftOffer.hidden = true;
            refreshUnsaved();
        });
    </script>
<?php else: ?>
    <main class="container px-3">
        <?php
        $aboutTitle = 'Notepad';
        $aboutText = [];
        $aboutFile = __DIR__ . DIRECTORY_SEPARATOR . 'README.md';
        $aboutRaw = is_file($aboutFile) ? file_get_contents($aboutFile) : false;
        if (is_string($aboutRaw)) {
            $aboutRaw = preg_replace('/^\xEF\xBB\xBF/', '', $aboutRaw) ?? $aboutRaw;
            foreach (preg_split("/\n\s*\n/", trim($aboutRaw)) ?: [] as $block) {
                $block = trim($block);
                if ($block === '') {
                    continue;
                }
                if (preg_match('/^#+\s+/', $block)) {
                    if ($aboutText === [] && preg_match('/^#+\s*(.+)$/', $block, $aboutHeading)) {
                        $aboutTitle = $aboutHeading[1];
                        continue;
                    }
                    break;
                }
                $aboutText[] = $block;
            }
        }
        ?>
        <div class="card login-card mx-auto">
            <button
                type="button"
                class="login-info"
                data-bs-toggle="modal"
                data-bs-target="#about-modal"
                aria-label="О блокноте"
            >i</button>
            <div class="card-body p-4 p-md-5">
                <div class="text-center mb-4">
                    <div class="brand-mark mb-3">
                        <i class="bi bi-journal-text"></i>
                    </div>
                    <h1 class="h3 mb-1 fw-semibold">Notepad</h1>
                    <p class="text-secondary mb-0">Войдите, чтобы открыть заметки</p>
                </div>

                <?php if ($error !== ''): ?>
                    <div class="alert alert-danger py-2" role="alert">
                        <?= $error ?>
                    </div>
                <?php endif; ?>

                <form action="<?= $page ?>" method="post" novalidate>
                    <input type="hidden" name="action" value="login">
                    <div class="form-floating mb-3">
                        <input
                            type="text"
                            class="form-control"
                            id="login"
                            name="login"
                            placeholder="Логин"
                            value="<?= htmlspecialchars($loginValue, ENT_QUOTES, 'UTF-8') ?>"
                            autocomplete="username"
                        >
                        <label for="login">Логин</label>
                    </div>

                    <div class="form-floating mb-4">
                        <input
                            type="password"
                            class="form-control"
                            id="password"
                            name="password"
                            placeholder="Пароль"
                            autocomplete="current-password"
                        >
                        <label for="password">Пароль</label>
                    </div>

                    <button type="submit" class="btn btn-login w-100">
                        <i class="bi bi-box-arrow-in-right me-1"></i>
                        Войти
                    </button>
                    <p class="login-caption">Created for life and for you...</p>
                </form>
            </div>
        </div>
        <div class="modal fade" id="about-modal" tabindex="-1" aria-labelledby="about-modal-title" aria-hidden="true">
            <div class="modal-dialog modal-dialog-centered">
                <div class="modal-content about-modal">
                    <div class="modal-header">
                        <h2 class="modal-title h5" id="about-modal-title"><?= htmlspecialchars($aboutTitle, ENT_QUOTES, 'UTF-8') ?></h2>
                        <button type="button" class="btn-close" data-bs-dismiss="modal" aria-label="Закрыть"></button>
                    </div>
                    <div class="modal-body">
                        <?php foreach ($aboutText as $paragraph): ?>
                            <p><?= htmlspecialchars($paragraph, ENT_QUOTES, 'UTF-8') ?></p>
                        <?php endforeach; ?>
                    </div>
                </div>
            </div>
        </div>
    </main>
    <script src="vendor/bootstrap/js/bootstrap.bundle.min.js"></script>
    <script>
        (function () {
            var seenKey = 'notepad-about-seen';
            var modalEl = document.getElementById('about-modal');
            if (!modalEl || !window.bootstrap) {
                return;
            }
            try {
                if (localStorage.getItem(seenKey)) {
                    return;
                }
            } catch (error) {
                return;
            }
            modalEl.addEventListener('hidden.bs.modal', function () {
                try {
                    localStorage.setItem(seenKey, '1');
                } catch (error) {
                }
            });
            bootstrap.Modal.getOrCreateInstance(modalEl).show();
        })();
    </script>
<?php endif; ?>
</body>
</html>
