<?php
/**
 * ============================================================
 *  BATTLE ARENA - ZapUPI Payment Webhook Handler
 *  Place this file in your ROOT folder on your web server.
 *  Then paste the URL of this file into ZapUPI Dashboard
 *  under Webhook URL (e.g. https://yourdomain.com/webhook.php)
 * ============================================================
 *
 *  This file handles TWO things:
 *  1. CREATE ORDER  → Proxy for creating ZapUPI payment orders
 *     (called by user app to bypass CORS restrictions)
 *  2. PAYMENT WEBHOOK → Receives callback from ZapUPI when
 *     payment is confirmed, then credits user wallet in Firebase
 * ============================================================
 */

// ─── CONFIGURATION ──────────────────────────────────────────
// Your ZapUPI API Token
define('ZAPUPI_TOKEN',    '328f261e0118d9203fb2d3473f2f3fa7');

// Your ZapUPI Secret Key (for webhook signature verification)
define('ZAPUPI_SECRET',   'fd2fb86198b1b86f288b706eaf96ef1d');

// Firebase Realtime Database URL
define('FIREBASE_DB_URL', 'https://rst-battle-default-rtdb.asia-southeast1.firebasedatabase.app');

// Firebase Web API Key (for auth / service account token generation)
define('FIREBASE_API_KEY', 'AIzaSyBr5tbs2y1bYdeKLUzUgurY0-Ip59NFYig');

// Firebase Service Account JSON path (optional – for server-side auth)
// If you have a service account JSON, put its path here.
// Otherwise leave empty – database security rules must allow write.
define('FIREBASE_SERVICE_ACCOUNT_JSON', '');

// CORS: Which domains can call this proxy (your app's domain)
define('ALLOWED_ORIGIN', '*'); // Change to your domain for security e.g. 'https://yourdomain.com'

// Log file path (set to '' to disable logging)
define('LOG_FILE', __DIR__ . '/webhook_log.txt');
// ─────────────────────────────────────────────────────────────

// ─── CORS HEADERS ────────────────────────────────────────────
header('Access-Control-Allow-Origin: ' . ALLOWED_ORIGIN);
header('Access-Control-Allow-Methods: POST, GET, OPTIONS');
header('Access-Control-Allow-Headers: Content-Type, Authorization');
header('Content-Type: application/json');

if ($_SERVER['REQUEST_METHOD'] === 'OPTIONS') {
    http_response_code(200);
    exit;
}

// ─── ROUTING ─────────────────────────────────────────────────
$action = $_GET['action'] ?? '';
$rawBody = file_get_contents('php://input');
$input = json_decode($rawBody, true) ?? [];

writeLog("REQUEST action={$action} method={$_SERVER['REQUEST_METHOD']} body=" . substr($rawBody, 0, 500));

if ($action === 'create_order') {
    // ── PROXY: Create ZapUPI Payment Order ──────────────────
    handleCreateOrder($input);
} else {
    // ── WEBHOOK: Payment Confirmation from ZapUPI ───────────
    handleWebhook($rawBody, $input);
}

// ═════════════════════════════════════════════════════════════
//  FUNCTION: Create Payment Order (Proxy)
// ═════════════════════════════════════════════════════════════
function handleCreateOrder(array $input): void
{
    $required = ['amount', 'order_id', 'uid', 'email'];
    foreach ($required as $field) {
        if (empty($input[$field])) {
            jsonResponse(['status' => 'error', 'message' => "Missing field: {$field}"], 400);
        }
    }

    $amount   = floatval($input['amount']);
    $orderId  = sanitize($input['order_id']);
    $uid      = sanitize($input['uid']);
    $email    = sanitize($input['email']);
    $name     = sanitize($input['name'] ?? 'User');
    $mobile   = sanitize($input['mobile'] ?? '9999999999');
    $webhookUrl = 'https://' . $_SERVER['HTTP_HOST'] . $_SERVER['PHP_SELF'];

    $payload = [
        'amount'          => $amount,
        'order_id'        => $orderId,
        'customer_name'   => $name,
        'customer_email'  => $email,
        'customer_mobile' => $mobile,
        'description'     => "Battle Arena Wallet Deposit - {$uid}",
        'webhook_url'     => $webhookUrl,
        'redirect_url'    => '',
    ];

    $result = zapUpiRequest('POST', 'https://api.zapupi.io/v1/payment/create', $payload);

    if (isset($result['error'])) {
        writeLog("CreateOrder FAILED: " . json_encode($result));
        jsonResponse(['status' => 'error', 'message' => $result['error']], 500);
    }

    writeLog("CreateOrder SUCCESS orderId={$orderId} amount={$amount}");
    jsonResponse($result);
}

// ═════════════════════════════════════════════════════════════
//  FUNCTION: Handle Incoming Webhook from ZapUPI
// ═════════════════════════════════════════════════════════════
function handleWebhook(string $rawBody, array $data): void
{
    // ── 1. Verify Signature ──────────────────────────────────
    $receivedSig = $_SERVER['HTTP_X_ZAPUPI_SIGNATURE']
                ?? $_SERVER['HTTP_X_SIGNATURE']
                ?? ($_GET['signature'] ?? '');

    if (!empty($receivedSig)) {
        $expectedSig = hash_hmac('sha256', $rawBody, ZAPUPI_SECRET);
        if (!hash_equals($expectedSig, $receivedSig)) {
            writeLog("Webhook SIGNATURE MISMATCH received={$receivedSig}");
            jsonResponse(['status' => 'error', 'message' => 'Invalid signature'], 403);
        }
    }

    // ── 2. Parse Payment Data ────────────────────────────────
    $status   = strtolower($data['status']   ?? $data['payment_status']   ?? '');
    $orderId  = $data['order_id']  ?? $data['merchant_order_id'] ?? '';
    $amount   = floatval($data['amount'] ?? $data['paid_amount'] ?? 0);
    $txnId    = $data['transaction_id'] ?? $data['txn_id'] ?? '';

    writeLog("Webhook received: status={$status} orderId={$orderId} amount={$amount} txn={$txnId}");

    if ($status !== 'success' && $status !== 'paid' && $status !== 'completed') {
        writeLog("Webhook: Non-success status={$status}, skipping.");
        jsonResponse(['status' => 'received', 'message' => "Status {$status} noted, no action."], 200);
    }

    if (empty($orderId)) {
        writeLog("Webhook: Missing order_id");
        jsonResponse(['status' => 'error', 'message' => 'Missing order_id'], 400);
    }

    // ── 3. Extract UID from order ID ────────────────────────
    // Order ID format: BA_{uid}_{timestamp}
    $parts = explode('_', $orderId);
    if (count($parts) < 3 || $parts[0] !== 'BA') {
        writeLog("Webhook: Invalid order_id format: {$orderId}");
        jsonResponse(['status' => 'error', 'message' => 'Invalid order_id format'], 400);
    }
    // UID is the middle part (may contain underscores in Firebase UIDs)
    array_shift($parts); // remove 'BA'
    array_pop($parts);   // remove timestamp
    $uid = implode('_', $parts);

    writeLog("Webhook: Processing payment for uid={$uid} orderId={$orderId} amount={$amount}");

    // ── 4. Check duplicate (idempotency) ────────────────────
    $existingDeposit = firebaseGet("depositRequests/{$uid}/{$orderId}");
    if ($existingDeposit && ($existingDeposit['status'] ?? '') === 'approved') {
        writeLog("Webhook: Duplicate callback for orderId={$orderId}, already approved.");
        jsonResponse(['status' => 'ok', 'message' => 'Already processed'], 200);
    }

    // ── 5. Get current user balance ──────────────────────────
    $userSnap = firebaseGet("users/{$uid}");
    if (!$userSnap) {
        writeLog("Webhook: User not found uid={$uid}");
        jsonResponse(['status' => 'error', 'message' => 'User not found'], 404);
    }

    $currentBalance     = floatval($userSnap['balance']         ?? 0);
    $currentDeposited   = floatval($userSnap['depositedAmount'] ?? 0);

    $newBalance   = round($currentBalance   + $amount, 2);
    $newDeposited = round($currentDeposited + $amount, 2);

    // ── 6. Update Firebase atomically ───────────────────────
    // Update user balance
    $balanceUpdate = firebasePatch("users/{$uid}", [
        'balance'         => $newBalance,
        'depositedAmount' => $newDeposited,
    ]);

    // Update deposit request status
    $depositUpdate = firebasePatch("depositRequests/{$uid}/{$orderId}", [
        'status'        => 'approved',
        'txnId'         => $txnId,
        'approvedAt'    => time() * 1000,
        'approvedAmount'=> $amount,
    ]);

    // ── 7. Send notification to user ─────────────────────────
    $notifId = 'notif_' . uniqid();
    firebasePut("notifications/{$uid}/{$notifId}", [
        'title'     => '💰 Deposit Successful!',
        'message'   => "₹{$amount} has been added to your wallet. New balance: ₹{$newBalance}",
        'type'      => 'deposit',
        'timestamp' => time() * 1000,
        'read'      => false,
        'orderId'   => $orderId,
        'amount'    => $amount,
    ]);

    writeLog("Webhook: SUCCESS uid={$uid} amount={$amount} newBalance={$newBalance}");
    jsonResponse(['status' => 'success', 'message' => 'Wallet credited successfully', 'new_balance' => $newBalance]);
}

// ═════════════════════════════════════════════════════════════
//  FIREBASE HELPERS (REST API)
// ═════════════════════════════════════════════════════════════

/**
 * GET data from Firebase Realtime Database
 */
function firebaseGet(string $path): ?array
{
    $url = FIREBASE_DB_URL . '/' . $path . '.json';
    $result = httpRequest('GET', $url);
    if ($result === null || $result === 'null') return null;
    $decoded = json_decode($result, true);
    return is_array($decoded) ? $decoded : null;
}

/**
 * PATCH (update) data in Firebase
 */
function firebasePatch(string $path, array $data): bool
{
    $url = FIREBASE_DB_URL . '/' . $path . '.json';
    $result = httpRequest('PATCH', $url, $data);
    return $result !== false;
}

/**
 * PUT (set) data in Firebase
 */
function firebasePut(string $path, array $data): bool
{
    $url = FIREBASE_DB_URL . '/' . $path . '.json';
    $result = httpRequest('PUT', $url, $data);
    return $result !== false;
}

/**
 * Generic HTTP request using cURL
 */
function httpRequest(string $method, string $url, ?array $body = null): ?string
{
    $ch = curl_init();
    curl_setopt_array($ch, [
        CURLOPT_URL            => $url,
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_CUSTOMREQUEST  => $method,
        CURLOPT_TIMEOUT        => 15,
        CURLOPT_SSL_VERIFYPEER => true,
        CURLOPT_HTTPHEADER     => ['Content-Type: application/json'],
    ]);
    if ($body !== null) {
        curl_setopt($ch, CURLOPT_POSTFIELDS, json_encode($body));
    }
    $response = curl_exec($ch);
    $httpCode = curl_getinfo($ch, CURLINFO_HTTP_CODE);
    $curlErr  = curl_error($ch);
    curl_close($ch);

    if ($curlErr) {
        writeLog("cURL Error [{$method} {$url}]: {$curlErr}");
        return null;
    }
    if ($httpCode < 200 || $httpCode >= 300) {
        writeLog("HTTP {$httpCode} [{$method} {$url}]: " . substr($response, 0, 300));
        return null;
    }
    return $response;
}

/**
 * Call ZapUPI API with Bearer token
 */
function zapUpiRequest(string $method, string $url, array $body = []): array
{
    $ch = curl_init();
    curl_setopt_array($ch, [
        CURLOPT_URL            => $url,
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_CUSTOMREQUEST  => $method,
        CURLOPT_TIMEOUT        => 30,
        CURLOPT_SSL_VERIFYPEER => true,
        CURLOPT_POSTFIELDS     => json_encode($body),
        CURLOPT_HTTPHEADER     => [
            'Content-Type: application/json',
            'Authorization: Bearer ' . ZAPUPI_TOKEN,
        ],
    ]);
    $response = curl_exec($ch);
    $httpCode = curl_getinfo($ch, CURLINFO_HTTP_CODE);
    $curlErr  = curl_error($ch);
    curl_close($ch);

    if ($curlErr) {
        return ['error' => "cURL error: {$curlErr}"];
    }
    $decoded = json_decode($response, true);
    if (!is_array($decoded)) {
        return ['error' => "Invalid response from ZapUPI (HTTP {$httpCode}): " . substr($response, 0, 200)];
    }
    return $decoded;
}

// ═════════════════════════════════════════════════════════════
//  UTILITY HELPERS
// ═════════════════════════════════════════════════════════════

function jsonResponse(array $data, int $code = 200): void
{
    http_response_code($code);
    echo json_encode($data, JSON_UNESCAPED_UNICODE | JSON_PRETTY_PRINT);
    exit;
}

function sanitize(string $str): string
{
    return htmlspecialchars(strip_tags(trim($str)), ENT_QUOTES, 'UTF-8');
}

function writeLog(string $msg): void
{
    if (!LOG_FILE) return;
    $timestamp = date('Y-m-d H:i:s');
    $line = "[{$timestamp}] {$msg}" . PHP_EOL;
    file_put_contents(LOG_FILE, $line, FILE_APPEND | LOCK_EX);
}
