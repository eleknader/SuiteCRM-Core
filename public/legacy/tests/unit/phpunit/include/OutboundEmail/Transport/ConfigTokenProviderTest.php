<?php

use SuiteCRM\Test\SuitePHPUnitFrameworkTestCase;

require_once __DIR__ . '/../../../../../../include/OutboundEmail/Transport/TokenProviderInterface.php';
require_once __DIR__ . '/../../../../../../include/OutboundEmail/Transport/MailTransportAccountConfig.php';
require_once __DIR__ . '/../../../../../../include/OutboundEmail/Transport/ConfigTokenProvider.php';

class ConfigTokenProviderTest extends SuitePHPUnitFrameworkTestCase
{
    protected function setUp(): void
    {
        parent::setUp();
        get_sugar_config_defaults();
    }

    public function testReturnsConfiguredTokenBeforeOAuthLookup(): void
    {
        global $sugar_config;

        $sugar_config['graph_mail_access_token'] = 'cfg-access-token';

        $provider = new ConfigTokenProviderTestDouble();
        $config = new MailTransportAccountConfig();
        $config->oauthConnectionId = 'conn-id';

        self::assertSame('cfg-access-token', $provider->getAccessToken($config));
        self::assertSame(0, $provider->service->hasExpiredCalls);
        self::assertSame(0, $provider->service->refreshCalls);
    }

    public function testReturnsExistingAccessTokenWhenNotExpired(): void
    {
        $provider = new ConfigTokenProviderTestDouble();
        $provider->connection->access_token = 'existing-access-token';
        $provider->service->expiredFeedback = ['expired' => false, 'refreshToken' => false];

        $config = new MailTransportAccountConfig();
        $config->oauthConnectionId = 'conn-id';

        self::assertSame('existing-access-token', $provider->getAccessToken($config));
        self::assertSame(1, $provider->service->hasExpiredCalls);
        self::assertSame(0, $provider->service->refreshCalls);
    }

    public function testRefreshesExpiredTokenAndReturnsRotatedAccessToken(): void
    {
        $provider = new ConfigTokenProviderTestDouble();
        $provider->connection->access_token = 'stale-token';
        $provider->connection->refresh_token = 'stale-refresh';
        $provider->service->expiredFeedback = ['expired' => true, 'refreshToken' => true];
        $provider->service->refreshResult = ['success' => true, 'message' => 'ok'];
        $provider->service->newAccessToken = '{"access_token":"rotated-access-token"}';
        $provider->service->newRefreshToken = 'rotated-refresh-token';

        $config = new MailTransportAccountConfig();
        $config->oauthConnectionId = 'conn-id';

        self::assertSame('rotated-access-token', $provider->getAccessToken($config));
        self::assertSame(1, $provider->service->hasExpiredCalls);
        self::assertSame(1, $provider->service->refreshCalls);
        self::assertSame('rotated-refresh-token', $provider->connection->refresh_token);
    }

    public function testReturnsEmptyWhenExpiredAndRefreshFails(): void
    {
        $provider = new ConfigTokenProviderTestDouble();
        $provider->connection->access_token = '';
        $provider->connection->refresh_token = 'refresh-token';
        $provider->service->expiredFeedback = ['expired' => true, 'refreshToken' => true];
        $provider->service->refreshResult = ['success' => false, 'message' => 'refresh failed'];

        $config = new MailTransportAccountConfig();
        $config->oauthConnectionId = 'conn-id';

        self::assertSame('', $provider->getAccessToken($config));
        self::assertSame(1, $provider->service->refreshCalls);
    }
}

class ConfigTokenProviderTestDouble extends ConfigTokenProvider
{
    /** @var object */
    public $connection;
    /** @var ConfigTokenProviderTestService */
    public $service;

    public function __construct()
    {
        $this->connection = (object)[
            'access_token' => '',
            'refresh_token' => '',
            'expires_in' => '',
        ];
        $this->service = new ConfigTokenProviderTestService($this->connection);
    }

    protected function loadOAuthConnection(string $connectionId): ?object
    {
        return $this->connection;
    }

    protected function createOAuthAuthorizationService(): ?object
    {
        return $this->service;
    }

    protected function log(string $level, string $message): void
    {
        // No-op in tests.
    }
}

class ConfigTokenProviderTestService
{
    /** @var object */
    private $connection;
    /** @var array<string, bool> */
    public $expiredFeedback = ['expired' => false, 'refreshToken' => false];
    /** @var array<string, mixed> */
    public $refreshResult = ['success' => true, 'message' => 'ok'];
    /** @var string */
    public $newAccessToken = '';
    /** @var string */
    public $newRefreshToken = '';
    /** @var int */
    public $hasExpiredCalls = 0;
    /** @var int */
    public $refreshCalls = 0;

    public function __construct(object $connection)
    {
        $this->connection = $connection;
    }

    public function hasConnectionTokenExpired(object $connection): array
    {
        $this->hasExpiredCalls++;
        return $this->expiredFeedback;
    }

    public function refreshConnectionToken(object $connection): array
    {
        $this->refreshCalls++;

        if (!empty($this->refreshResult['success'])) {
            if ($this->newAccessToken !== '') {
                $this->connection->access_token = $this->newAccessToken;
            }
            if ($this->newRefreshToken !== '') {
                $this->connection->refresh_token = $this->newRefreshToken;
            }
        }

        return $this->refreshResult;
    }
}
