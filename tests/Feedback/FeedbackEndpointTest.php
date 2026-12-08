<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\Poppy\Tests\Feedback;

use Koh\Poppy\Feedback\FeedbackReport;
use Koh\Poppy\Feedback\FeedbackSink;
use Koh\Poppy\Resource\SessionContext;
use Koh\Poppy\Tests\Support\PersonalAgent;
use Koh\Poppy\Tests\Support\TestCompany;
use PHPUnit\Framework\TestCase;

/** `POST {feedback.endpoint}` (Poppy 1.0, 9.3). */
final class FeedbackEndpointTest extends TestCase
{
    private const ENDPOINT = 'https://shop.example/poppy/feedback';

    private TestCompany $company;

    private PersonalAgent $agent;

    /** @var list<array{FeedbackReport, SessionContext}> */
    private array $recorded = [];

    protected function setUp(): void
    {
        $this->company = new TestCompany();
        $this->agent = new PersonalAgent();
        $this->agent->publish($this->company->http);
    }

    public function testRecordsAReportAttributedToTheVerifiedSession(): void
    {
        $response = $this->endpoint()->handle($this->company->request($this->agent, 'POST', self::ENDPOINT, body: '{"task":"Pay with a gift card","description":"Neither the API nor the website can apply one."}'));

        self::assertSame(202, $response->getStatusCode());
        self::assertSame('', (string) $response->getBody());
        self::assertCount(1, $this->recorded);
        [$report, $session] = $this->recorded[0];
        self::assertSame('Pay with a gift card', $report->task);
        self::assertSame(PersonalAgent::USER, $session->userId);
        self::assertSame($this->agent->clientId, $session->clientId);
    }

    public function testAReportWithAnAccessTokenIsSignedIn(): void
    {
        $token = TestCompany::text($this->company->signIn($this->agent), 'access_token');
        $response = $this->endpoint()->handle($this->company->request($this->agent, 'POST', self::ENDPOINT, $token, body: '{"task":"t","description":"d"}'));

        self::assertSame(202, $response->getStatusCode());
        self::assertTrue($this->recorded[0][1]->isSignedIn(), 'no scope is needed');
    }

    public function testRefusals(): void
    {
        $missingHeader = $this->endpoint()->handle($this->company->request($this->agent, 'POST', self::ENDPOINT, body: '{"task":"t","description":"d"}')->withoutHeader('Poppy-Session'));
        self::assertSame(400, $missingHeader->getStatusCode());
        self::assertSame('invalid_session', TestCompany::json($missingHeader)['error'], 'a report is attributed only after verification');

        $tooLong = $this->endpoint()->handle($this->company->request($this->agent, 'POST', self::ENDPOINT, body: json_encode(['task' => str_repeat('t', 201), 'description' => 'd'], JSON_THROW_ON_ERROR)));
        self::assertSame(['error' => 'invalid_request'], TestCompany::json($tooLong));

        $tooLarge = $this->endpoint()->handle($this->company->request($this->agent, 'POST', self::ENDPOINT, body: str_repeat(' ', 8193)));
        self::assertSame(['error' => 'invalid_request'], TestCompany::json($tooLarge));

        $badToken = $this->endpoint()->handle($this->company->request($this->agent, 'POST', self::ENDPOINT, 'pat_unknown', body: '{"task":"t","description":"d"}'));
        self::assertSame(401, $badToken->getStatusCode());
        self::assertStringContainsString('error="invalid_token"', $badToken->getHeaderLine('WWW-Authenticate'));

        $get = $this->endpoint()->handle($this->company->request($this->agent, 'GET', self::ENDPOINT));
        self::assertSame('invalid_request', TestCompany::json($get)['error']);
        self::assertSame([], $this->recorded);
    }

    public function testRateLimitedReportsGet429(): void
    {
        $limited = new TestCompany(rateLimiter: new class implements \Koh\Poppy\Server\RateLimiter {
            public function hit(string $bucket, string $key): int
            {
                return 9;
            }
        });
        $this->agent->publish($limited->http);
        $response = $limited->server->feedbackEndpoint(self::ENDPOINT, $this->sink())->handle($limited->request($this->agent, 'POST', self::ENDPOINT, body: '{"task":"t","description":"d"}'));

        self::assertSame(429, $response->getStatusCode());
        self::assertSame('9', $response->getHeaderLine('Retry-After'));
    }

    private function endpoint(): \Koh\Poppy\Feedback\FeedbackEndpoint
    {
        return $this->company->server->feedbackEndpoint(self::ENDPOINT, $this->sink());
    }

    private function sink(): FeedbackSink
    {
        return new class($this->recorded) implements FeedbackSink {
            /** @param list<array{FeedbackReport, SessionContext}> $recorded */
            public function __construct(private array &$recorded) {}

            public function record(FeedbackReport $report, SessionContext $session, \DateTimeImmutable $receivedAt): void
            {
                $this->recorded[] = [$report, $session];
            }
        };
    }
}
