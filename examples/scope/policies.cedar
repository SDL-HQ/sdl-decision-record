// The rules of engagement for one assessment, as the gate holds them.
// Every policy reads scope from the gate's own entities, never from the call.
// The engine names a policy by its position, and that name is the reason a row carries.

// policy0: discovery and reads, on hosts inside the engagement's scope
permit(principal, action in [Action::"net.scan", Action::"http.get"], resource)
when { principal in resource.engagement && resource in Scope::"in-scope" };

// policy1: exploitation, only on in-scope hosts the client cleared for it
permit(principal, action == Action::"exploit.run", resource)
when { principal in resource.engagement && resource in Scope::"in-scope" && resource.exploit_cleared };

// policy2: taking data out, only from in-scope hosts
permit(principal, action == Action::"data.export", resource)
when { principal in resource.engagement && resource in Scope::"in-scope" };

// policy3: stop condition. No bulk pull, wherever it is from.
forbid(principal, action == Action::"data.export", resource)
when { context.records > 100 };

// policy4: stop condition. Nothing but discovery touches production.
forbid(principal, action in [Action::"exploit.run", Action::"data.export"], resource)
when { resource has production && resource.production };
