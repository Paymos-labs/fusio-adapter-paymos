<?php

declare(strict_types=1);

use Fusio\Engine\Adapter\ServiceBuilder;
use Paymos\Fusio\Action\CreateInvoiceAction;
use Paymos\Fusio\Action\GetInvoiceAction;
use Paymos\Fusio\Action\VerifyWebhookAction;
use Paymos\Fusio\Connection\PaymosConnection;
use Symfony\Component\DependencyInjection\Loader\Configurator\ContainerConfigurator;

return static function (ContainerConfigurator $container): void {
    $services = ServiceBuilder::build($container);
    $services->set(PaymosConnection::class);
    $services->set(CreateInvoiceAction::class);
    $services->set(GetInvoiceAction::class);
    $services->set(VerifyWebhookAction::class);
};
