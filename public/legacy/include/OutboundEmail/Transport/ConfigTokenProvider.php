<?php

if (!defined('sugarEntry') || !sugarEntry) {
    die('Not A Valid Entry Point');
}

class ConfigTokenProvider implements TokenProviderInterface
{
    public function getAccessToken(MailTransportAccountConfig $config): string
    {
        $explicitToken = trim((string)($config->accessToken ?? ''));
        if ($explicitToken !== '') {
            return $explicitToken;
        }

        $configuredToken = trim((string)$this->getFirstConfigValue([
            'graph_mailer_access_token',
            'graph_mail_access_token',
        ], ''));
        if ($configuredToken !== '') {
            return $configuredToken;
        }

        $connectionId = trim((string)($config->oauthConnectionId ?? ''));
        if ($connectionId !== '') {
            $token = $this->getTokenFromOAuthConnection($connectionId);
            if ($token !== '') {
                return $token;
            }
        }

        return '';
    }

    /**
     * PR2 scope: use existing External OAuth Connection and refresh
     * delegated tokens when expired.
     */
    protected function getTokenFromOAuthConnection(string $connectionId): string
    {
        try {
            $connection = $this->loadOAuthConnection($connectionId);
            if (empty($connection)) {
                $this->log('warn', 'ConfigTokenProvider: OAuth connection not found: ' . $connectionId);
                return '';
            }

            $service = $this->createOAuthAuthorizationService();
            if ($service !== null) {
                $this->refreshConnectionIfNeeded($service, $connection);
            }

            $rawAccess = trim((string)($connection->access_token ?? ''));
            $token = $this->extractAccessToken($rawAccess);
            if ($token !== '') {
                return $token;
            }

            // Fallback only. Some providers return opaque payload wrappers.
            $rawRefresh = trim((string)($connection->refresh_token ?? ''));
            return $this->extractAccessToken($rawRefresh);
        } catch (\Throwable $e) {
            $this->log('warn', 'ConfigTokenProvider: failed to resolve OAuth access token: ' . $e->getMessage());
        }

        return '';
    }

    protected function loadOAuthConnection(string $connectionId): ?object
    {
        if (!class_exists('BeanFactory')) {
            require_once 'data/BeanFactory.php';
        }

        /** @var object|null $connection */
        $connection = BeanFactory::getBean('ExternalOAuthConnection', $connectionId);

        return $connection;
    }

    protected function createOAuthAuthorizationService(): ?object
    {
        if (!class_exists('OAuthAuthorizationService')) {
            require_once 'modules/ExternalOAuthConnection/services/OAuthAuthorizationService.php';
        }

        if (!class_exists('OAuthAuthorizationService')) {
            return null;
        }

        return new OAuthAuthorizationService();
    }

    /**
     * @param object $service
     * @param object $connection
     */
    protected function refreshConnectionIfNeeded(object $service, object $connection): void
    {
        $hasExpired = ['expired' => false, 'refreshToken' => false];
        if (method_exists($service, 'hasConnectionTokenExpired')) {
            $feedback = $service->hasConnectionTokenExpired($connection);
            if (is_array($feedback)) {
                $hasExpired = array_merge($hasExpired, $feedback);
            }
        }

        $isExpired = !empty($hasExpired['expired']);
        $canRefresh = !empty($hasExpired['refreshToken']);

        // Missing expiry metadata but token exists: do not force refresh.
        if (!$isExpired) {
            return;
        }

        if (!$canRefresh || !method_exists($service, 'refreshConnectionToken')) {
            $this->log('warn', 'ConfigTokenProvider: token expired and no refresh path available');
            return;
        }

        $refreshResult = $service->refreshConnectionToken($connection);
        if (!is_array($refreshResult) || empty($refreshResult['success'])) {
            $message = is_array($refreshResult) ? (string)($refreshResult['message'] ?? 'unknown refresh failure') : 'unknown refresh failure';
            $this->log('warn', 'ConfigTokenProvider: token refresh failed: ' . $message);
            return;
        }

        $this->log('debug', 'ConfigTokenProvider: token refresh succeeded');
    }

    private function getFirstConfigValue(array $keys, $default = null)
    {
        $config = $GLOBALS['sugar_config'] ?? [];
        foreach ($keys as $key) {
            if (array_key_exists($key, $config)) {
                return $config[$key];
            }
        }

        return $default;
    }

    private function extractAccessToken(string $value): string
    {
        $value = trim(str_replace(["\r", "\n"], '', $value));
        if ($value === '') {
            return '';
        }

        // Plain JWT or opaque token.
        if (strpos($value, '.') !== false || preg_match('/^[A-Za-z0-9_\-~\+\/=]{20,}$/', $value)) {
            if (substr_count($value, '.') === 2 || strpos($value, '{') === false) {
                return $value;
            }
        }

        // JSON object
        if ($value[0] === '{' || $value[0] === '[') {
            $json = json_decode($value, true);
            if (is_array($json)) {
                foreach (['access_token', 'token', 'AccessToken', 'accessToken'] as $key) {
                    if (!empty($json[$key])) {
                        return trim((string)$json[$key]);
                    }
                }
            }
        }

        // Serialized payload
        if (preg_match('/^(a|s):\d+:/', $value)) {
            $decoded = @unserialize($value);
            if (is_array($decoded)) {
                foreach (['access_token', 'token', 'AccessToken', 'accessToken'] as $key) {
                    if (!empty($decoded[$key])) {
                        return trim((string)$decoded[$key]);
                    }
                }
            } elseif (is_string($decoded) && $decoded !== '') {
                return trim($decoded);
            }
        }

        // base64/base64url wrapper
        $decoded = $this->tryBase64Decode($value);
        if ($decoded !== '') {
            return $this->extractAccessToken($decoded);
        }

        return '';
    }

    private function tryBase64Decode(string $value): string
    {
        $value = trim($value);
        if ($value === '') {
            return '';
        }

        $normalized = strtr($value, '-_', '+/');
        $remainder = strlen($normalized) % 4;
        if ($remainder > 0) {
            $normalized .= str_repeat('=', 4 - $remainder);
        }

        $decoded = base64_decode($normalized, true);
        if (!is_string($decoded) || $decoded === '') {
            return '';
        }

        if (preg_match('/[^\x09\x0A\x0D\x20-\x7E]/', $decoded)) {
            return '';
        }

        return trim($decoded);
    }

    protected function log(string $level, string $message): void
    {
        if (!isset($GLOBALS['log']) || !is_object($GLOBALS['log'])) {
            return;
        }

        $level = strtolower(trim($level));
        if (!method_exists($GLOBALS['log'], $level)) {
            $level = 'debug';
        }

        $GLOBALS['log']->{$level}($message);
    }
}
