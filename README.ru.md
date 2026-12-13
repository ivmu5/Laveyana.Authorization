# Laveyana.Authorization

[English](README.md) | Русский

Гранулярная авторизация операций на стороне получателя. Запрет по умолчанию, независимо от транспорта и интерфейса. Лицензия MIT.

## Состояние

Кандидат в разработке: точные разрешения, неизменяемые снимки политик в памяти, типизированные ограничения параметров, скользящие лимиты частоты и одноразовые разрешения, привязанные к сессии. Запрос подтверждения не разрешает выполнение операции. Локальные одноразовые билеты подтверждения привязаны к точному запросу и ревизии политики. Добавлены просмотр эффективных прав без расходования квот, ограниченный аудит решений и строгий версионируемый формат политик. Добавлен локальный механизм подписок Event/Stream с повторной проверкой каждой доставки и закрытием при изменении политики. Реальные адаптеры аутентификации и UI, защищённое ОС долговременное хранилище ещё не завершены.

## Использование

```csharp
using Laveyana.Authorization;

var store = new InMemoryPermissionPolicyStore();
IPermissionEvaluator evaluator = new PolicyPermissionEvaluator(store, trustedValidator);
var decision = await evaluator.EvaluateAsync(validatedRequest, cancellationToken);
// Выполнять обработчик только при PermissionDecision.Allow.
```

Приложение предоставляет trustedValidator и validatedRequest на доверенной границе аутентификации и валидации схемы. Нельзя считать входящий DTO доказательством личности. Пустая политика запрещает всё. Точные контракты и ограничения описаны в [HANDOFF](docs/integration/HANDOFF.md).

## Сборка и проверки

SDK .NET 10. Консольные проверки без сторонних пакетов, CI Windows/Linux, пакеты только как артефакты.

```sh
dotnet restore Laveyana.Authorization.slnx
dotnet build Laveyana.Authorization.slnx -c Release --no-restore
dotnet run --project tests/Laveyana.Authorization.Checks -c Release --no-build
dotnet pack src/Laveyana.Authorization -c Release --no-build -o artifacts/packages
```

[Лицензия MIT](LICENSE)
