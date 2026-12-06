Google Login Test — phone number update
1. Back up your existing project. Extract google.login over the existing folder. Keep vendor/ and Composer files. config.php contains the supplied public client ID and local XAMPP DB defaults; restore custom DB credentials if needed.
2. Existing database: mobile_number already exists for this user. Do not import or drop the database. For other installations without the column, run ALTER TABLE users ADD COLUMN mobile_number VARCHAR(30) DEFAULT NULL AFTER email; once. database.sql is for fresh installations only.
3. Enable People API and save user.phonenumbers.read scope. If app is in testing, add your account as a test user if required.
4. Start Apache/MySQL, visit http://localhost/google.login/, sign in, then click Get mobile number from Google on dashboard. Choose the same account and grant consent. This extra click is deliberate: Google authorization is separate from authentication and requires user interaction. No client secret is used.
5. A number is not guaranteed. Google may not expose recovery/security phone numbers. No SMS verification is performed. Existing saved number is retained when no number is returned.
6. PHP 8.1+, PDO MySQL, cURL with working CA certificates and Composer google/apiclient required. For production use HTTPS, compiled Tailwind, private database configuration and appropriate privacy/consent disclosures. Live Google API and DB tests not performed.



https://console.cloud.google.com/projectcreate?utm_source=chatgpt.com
https://console.cloud.google.com/auth/clients?project=civil-honor-516905-s7&utm_source=chatgpt.com

composer require google/apiclient

define(
    'GOOGLE_CLIENT_ID',
    'My key'
);