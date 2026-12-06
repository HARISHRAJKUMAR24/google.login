<?php

declare(strict_types=1);

require __DIR__ . '/config.php';

header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store');

// JSON response
function result(
    bool $success,
    string $message,
    int $status = 200,
    bool $saved = false,
    array $extra = []
): never {

    http_response_code($status);

    echo json_encode(
        array_merge([
            'success' => $success,
            'message' => $message,
            'saved'   => $saved
        ], $extra),
        JSON_UNESCAPED_UNICODE |
            JSON_UNESCAPED_SLASHES
    );

    exit;
}

// Request validation
if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    result(false, 'Method not allowed', 405);
}

if (empty($_SESSION['user_id'])) {
    result(false, 'Sign in first', 401);
}

// CSRF protection
$csrf = $_SERVER['HTTP_X_CSRF_TOKEN'] ?? '';

if (
    empty($_SESSION['csrf_token']) ||
    !hash_equals($_SESSION['csrf_token'], $csrf)
) {
    result(false, 'Invalid security token', 403);
}

// Read request
$raw = file_get_contents(
    'php://input',
    false,
    null,
    0,
    20001
);

if ($raw === false || strlen($raw) > 20000) {
    result(false, 'Invalid request', 400);
}

$data = json_decode($raw, true);

$token = $data['access_token'] ?? null;

if (
    !is_string($token) ||
    !preg_match('/^[A-Za-z0-9._~+\/=\-]{1,8192}$/D', $token)
) {
    result(false, 'Invalid access token', 400);
}

// Google API request
function googleGet(
    string $url,
    ?string $token = null
): array {

    $ch = curl_init($url);

    $headers = [
        'Accept: application/json'
    ];

    if ($token !== null) {
        $headers[] = 'Authorization: Bearer ' . $token;
    }

    curl_setopt_array($ch, [
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_HTTPHEADER => $headers,
        CURLOPT_CONNECTTIMEOUT => 10,
        CURLOPT_TIMEOUT => 30,
        CURLOPT_FOLLOWLOCATION => false,
        CURLOPT_SSL_VERIFYPEER => true,
        CURLOPT_SSL_VERIFYHOST => 2
    ]);

    $body = curl_exec($ch);

    $status = curl_getinfo(
        $ch,
        CURLINFO_HTTP_CODE
    );

    $curlError = curl_errno($ch);

    curl_close($ch);

    if ($body === false) {
        throw new RuntimeException(
            'Google connection failed. cURL error: ' .
                $curlError
        );
    }

    $response = json_decode($body, true);

    if (!is_array($response)) {
        throw new RuntimeException(
            'Invalid Google API response'
        );
    }

    if ($status !== 200) {

        throw new RuntimeException(
            'Google API HTTP status: ' . $status
        );
    }

    return $response;
}

try {

    $db = db();

    // Find authenticated user
    $stmt = $db->prepare("
        SELECT id, google_id, mobile_number
        FROM users
        WHERE id = ?
        AND status = 1
        LIMIT 1
    ");

    $stmt->execute([
        $_SESSION['user_id']
    ]);

    $user = $stmt->fetch();

    if (!$user) {
        result(false, 'Account unavailable', 403);
    }

    // Validate access token
    $info = googleGet(
        'https://oauth2.googleapis.com/tokeninfo?access_token=' .
            rawurlencode($token)
    );

    $audience = $info['aud']
        ?? $info['audience']
        ?? $info['issued_to']
        ?? null;

    if ($audience !== GOOGLE_CLIENT_ID) {

        result(
            false,
            'Token belongs to a different application',
            403
        );
    }

    // Check phone number permission
    $requiredScope =
        'https://www.googleapis.com/auth/user.phonenumbers.read';

    $scopes = preg_split(
        '/\s+/',
        trim((string) ($info['scope'] ?? '')),
        -1,
        PREG_SPLIT_NO_EMPTY
    );

    if (!in_array($requiredScope, $scopes, true)) {

        result(
            false,
            'Phone number permission was not granted',
            403
        );
    }

    // Verify Google account identity
    $profile = googleGet(
        'https://openidconnect.googleapis.com/v1/userinfo',
        $token
    );

    if (
        (string) ($profile['sub'] ?? '') !==
        (string) $user['google_id']
    ) {

        result(
            false,
            'Select the same Google account used to sign in.',
            403
        );
    }

    // Fetch Google People API data
    // Do not restrict the source to PROFILE only.

    $person = googleGet(
        'https://people.googleapis.com/v1/people/me' .
            '?personFields=phoneNumbers,metadata',
        $token
    );

    $numbers = $person['phoneNumbers'] ?? [];

    if (!is_array($numbers)) {
        $numbers = [];
    }

    // Safe diagnostic information
    // Never log access tokens or actual phone numbers.

    $diagnostics = [
        'permission_granted' => true,
        'account_matched' => true,
        'people_api_success' => true,
        'phone_numbers_returned' => count($numbers)
    ];

    $validNumbers = [];

    foreach ($numbers as $entry) {

        if (!is_array($entry)) {
            continue;
        }

        // Prefer canonical format, fall back to raw value
        $candidates = [
            $entry['canonicalForm'] ?? null,
            $entry['value'] ?? null
        ];

        foreach ($candidates as $value) {

            if (!is_string($value)) {
                continue;
            }

            $value = trim($value);

            // Remove common formatting characters
            $value = preg_replace(
                '/[\s().-]+/u',
                '',
                $value
            );

            if (!is_string($value)) {
                continue;
            }

            // Convert international 00 prefix
            if (str_starts_with($value, '00')) {
                $value = '+' . substr($value, 2);
            }

            // Validate phone number format
            if (!preg_match(
                '/^\+?[0-9]{7,15}$/D',
                $value
            )) {
                continue;
            }

            $validNumbers[] = [
                'number' => $value,
                'primary' => !empty($entry['metadata']['primary']),
                'type' => strtolower(
                    (string) ($entry['type'] ?? '')
                )
            ];

            break;
        }
    }

    $diagnostics['valid_phone_numbers'] =
        count($validNumbers);

    // Google returned no usable phone numbers
    if (empty($validNumbers)) {

        $message = empty($numbers)
            ? 'Google People API returned no accessible phone numbers.'
            : 'Google returned phone data, but no supported phone number format was found.';

        result(
            true,
            $message . ' Existing saved data was not changed.',
            200,
            false,
            [
                'diagnostics' => $diagnostics
            ]
        );
    }

    // Prefer mobile numbers, then primary numbers
    usort(
        $validNumbers,
        static function (array $a, array $b): int {

            $scoreA =
                ($a['type'] === 'mobile' ? 10 : 0) +
                ($a['primary'] ? 5 : 0);

            $scoreB =
                ($b['type'] === 'mobile' ? 10 : 0) +
                ($b['primary'] ? 5 : 0);

            return $scoreB <=> $scoreA;
        }
    );

    $number = $validNumbers[0]['number'];

    // Save mobile number
    $stmt = $db->prepare("
        UPDATE users
        SET mobile_number = ?
        WHERE id = ?
        AND google_id = ?
        AND status = 1
    ");

    $stmt->execute([
        $number,
        $user['id'],
        $user['google_id']
    ]);

    // Confirm saved value
    $stmt = $db->prepare("
        SELECT mobile_number
        FROM users
        WHERE id = ?
        AND google_id = ?
        AND status = 1
        LIMIT 1
    ");

    $stmt->execute([
        $user['id'],
        $user['google_id']
    ]);

    $savedNumber = $stmt->fetchColumn();

    if ($savedNumber !== $number) {

        result(
            false,
            'Unable to confirm database update',
            500
        );
    }

    result(
        true,
        'Mobile number saved successfully',
        200,
        true,
        [
            'diagnostics' => $diagnostics
        ]
    );
} catch (Throwable $e) {

    // Log only safe error information
    error_log(
        'Google phone lookup failed: ' .
            get_class($e) .
            (
                get_class($e) === RuntimeException::class
                ? ' - ' . $e->getMessage()
                : ''
            )
    );

    result(
        false,
        'Unable to retrieve phone number. Check the PHP error log, People API and OAuth configuration.',
        502
    );
}
