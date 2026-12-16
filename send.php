<?php
/**
 * Обработчик формы заявки quantum-core.kz: отправляет письмо на info@quantum-core.kz.
 * Защита от спама: поле-ловушка (honeypot), минимальное время заполнения, лимит заявок с одного IP.
 * Ответ — JSON для отправки из браузера; без JavaScript — перенаправление на /spasibo/.
 */

declare(strict_types=1);

ini_set('display_errors', '0'); // ошибки — в журнал хостинга, не в ответ

// ---- Настройки ----
const MAIL_TO = 'info@quantum-core.kz';
const MAIL_FROM = 'noreply@quantum-core.kz';   // ящик домена: иначе письма могут попасть в спам
const MIN_SECONDS = 3;                          // быстрее — считаем ботом
const RATE_LIMIT = 5;                           // заявок с одного IP
const RATE_WINDOW = 600;                        // за 10 минут

header('X-Content-Type-Options: nosniff');
$wantsJson = stripos($_SERVER['HTTP_ACCEPT'] ?? '', 'application/json') !== false;

function respond(bool $ok, string $error = '', int $code = 200): void
{
    global $wantsJson;
    if ($wantsJson) {
        http_response_code($code);
        header('Content-Type: application/json; charset=utf-8');
        echo json_encode($ok ? ['ok' => true] : ['ok' => false, 'error' => $error], JSON_UNESCAPED_UNICODE);
    } elseif ($ok) {
        header('Location: /spasibo/', true, 303);
    } else {
        http_response_code($code);
        header('Content-Type: text/plain; charset=utf-8');
        echo $error;
    }
    exit;
}

function field(string $name, int $max): string
{
    $v = trim((string)($_POST[$name] ?? ''));
    $v = preg_replace('/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/u', '', $v) ?? '';
    return mb_substr($v, 0, $max);
}

function oneLine(string $v): string
{
    return trim(preg_replace('/[\r\n]+/', ' ', $v) ?? '');
}

if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
    header('Allow: POST');
    respond(false, 'Метод не поддерживается.', 405);
}

// Ловушка: настоящий посетитель поле не видит и не заполняет. Боту отвечаем «успешно», письмо не шлём.
if (field('website', 200) !== '') {
    respond(true);
}
$ts = (int)field('ts', 20);
if ($ts > 0 && time() - $ts < MIN_SECONDS) {
    respond(true);
}

// Лимит заявок с одного IP
$ip = $_SERVER['REMOTE_ADDR'] ?? 'unknown';
$rateFile = sys_get_temp_dir() . '/qc_form_' . hash('sha256', $ip);
$now = time();
$hits = [];
if (is_file($rateFile)) {
    $hits = array_filter(array_map('intval', explode(',', (string)file_get_contents($rateFile))), fn($t) => $t > $now - RATE_WINDOW);
}
if (count($hits) >= RATE_LIMIT) {
    respond(false, 'Слишком много заявок. Попробуйте позже.', 429);
}

$kind = field('kind', 20) === 'contact' ? 'contact' : 'pilot';
$org = oneLine(field('org', 200));
$name = oneLine(field('name', 120));
$contact = oneLine(field('contact', 200));
$nodes = oneLine(field('nodes', 60));
$message = field('message', 3000);
$page = oneLine(field('page', 200));
$consent = field('consent', 5);

if ($org === '' || $contact === '') {
    respond(false, 'Заполните организацию и контакт.', 422);
}
if ($consent !== '1') {
    respond(false, 'Нужно согласие на обработку данных.', 422);
}
// Ссылки в спаме — частый признак: больше трёх ссылок не принимаем
if (preg_match_all('~https?://~i', $message . ' ' . $org) > 3) {
    respond(true);
}

$subject = ($kind === 'pilot' ? 'Заявка на пилот Quant IMS' : 'Вопрос с сайта') . ': ' . $org;
$lines = [
    'Тип: ' . ($kind === 'pilot' ? 'заявка на пилот' : 'вопрос'),
    'Организация: ' . $org,
    'Имя: ' . ($name ?: '—'),
    'Контакт: ' . $contact,
];
if ($kind === 'pilot') {
    $lines[] = 'Компьютеров и серверов: ' . ($nodes ?: '—');
}
$lines[] = '';
$lines[] = $message !== '' ? $message : '(без комментария)';
$lines[] = '';
$lines[] = '—';
$lines[] = 'Страница: ' . ($page ?: '—');
$lines[] = 'Время: ' . date('d.m.Y H:i:s');
$lines[] = 'IP: ' . $ip;
$body = implode("\r\n", $lines);

$headers = [
    'From: ' . mb_encode_mimeheader('Сайт quantum-core.kz', 'UTF-8') . ' <' . MAIL_FROM . '>',
    'MIME-Version: 1.0',
    'Content-Type: text/plain; charset=UTF-8',
    'Content-Transfer-Encoding: 8bit',
];
if (filter_var($contact, FILTER_VALIDATE_EMAIL)) {
    $headers[] = 'Reply-To: ' . $contact;
}

$sent = mail(MAIL_TO, mb_encode_mimeheader($subject, 'UTF-8'), $body, implode("\r\n", $headers), '-f' . MAIL_FROM);
if (!$sent) {
    respond(false, 'Не удалось отправить заявку.', 500);
}

$hits[] = $now;
@file_put_contents($rateFile, implode(',', $hits), LOCK_EX);
respond(true);
