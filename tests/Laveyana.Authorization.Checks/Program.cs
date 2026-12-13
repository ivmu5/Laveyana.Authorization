using Laveyana.Authorization;

IPermissionEvaluator evaluator = new DenyAllPermissionEvaluator();
var request = new PermissionRequest("sender", "receiver", "key", "example.command", 1);
if (default(PermissionDecision) != PermissionDecision.Deny) throw new Exception("Unsafe enum default");
if (await evaluator.EvaluateAsync(request) != PermissionDecision.Deny) throw new Exception("Default policy must deny");
try { await evaluator.EvaluateAsync(request, new CancellationToken(true)); throw new Exception("Cancellation ignored"); }
catch (OperationCanceledException) { }
Console.WriteLine("Authorization checks passed.");
