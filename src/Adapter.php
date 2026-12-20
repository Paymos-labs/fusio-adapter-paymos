<?php

declare(strict_types=1);

namespace Paymos\Fusio;

use Fusio\Engine\AdapterInterface;

/**
 * Official Fusio v6 Adapter entrypoint for Paymos (`paymos/fusio-adapter-paymos`).
 *
 * Exposes `PaymosConnection`, `CreateInvoiceAction`, `GetInvoiceAction`,
 * and `VerifyWebhookAction` via Symfony Dependency Injection (`resources/container.php`).
 */
final class Adapter implements AdapterInterface
{
    public function getContainerFile(): string
    {
        return __DIR__ . '/../resources/container.php';
    }

    /**
     * Convenience alias returning the same Symfony container definition file path.
     */
    public function getDefinitionFile(): string
    {
        return $this->getContainerFile();
    }
}
