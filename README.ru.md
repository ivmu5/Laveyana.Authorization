# Laveyana.Authorization

[English](README.md) | Русский

Контракты авторизации отдельных операций с запретом доступа по умолчанию.

## Состояние

Начальная заготовка. Не готова к промышленному использованию. Не требует MAUI, сетевых сервисов или других пакетов Laveyana. Межбиблиотечные зависимости будут добавлены после согласования API. Сборка и выполнение проверок пока не подтверждены.

Метаданные запроса разрешения для конкретной операции, решения разрешить/запретить/запросить подтверждение и реализация, запрещающая все операции. Хранилище политик, интерфейс подтверждения и проверка доверия ещё не реализованы.

## Сборка и проверки

Требуется SDK .NET 10. Проверки — консольный проект без сторонних пакетов; ненулевой код завершения означает ошибку. GitHub Actions собирает проект на Windows и Linux, запускает проверки и сохраняет NuGet-пакеты как артефакты. Публикация на NuGet.org не включена.

```sh
dotnet restore Laveyana.Authorization.slnx
dotnet build Laveyana.Authorization.slnx -c Release --no-restore
dotnet run --project tests/Laveyana.Authorization.Checks -c Release --no-build
dotnet pack src/Laveyana.Authorization -c Release --no-build -o artifacts/packages
```

## Пример API

```csharp
using Laveyana.Authorization;

IPermissionEvaluator policy = new DenyAllPermissionEvaluator();
var result = await policy.EvaluateAsync(
    new PermissionRequest("sender", "target", "key-id", "lavpulse.playback.volume.set", 1));
```

## Структура

```text
src/Laveyana.Authorization/
tests/Laveyana.Authorization.Checks/
.github/workflows/verify.yml
Directory.Build.props
Laveyana.Authorization.slnx
```

## Дальнейшее развитие

Подключить аутентифицированные идентичности, Registry и Contracts. Реализовать политики по отправителю, получателю, операции и версии контракта; проверять ограничения параметров, подтверждения, отзыв, частоту вызовов и аудит у получателя.

## Лицензия

[MIT](LICENSE). Лицензия относится к этой библиотеке, а не к конечным приложениям.
