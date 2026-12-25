// The policy is an upper bound. Command mode still proposes a fresh request on each call.
// Keep the synthetic lab root in sync with the isolated suite's SHARED_ROW.
permit(principal, action == SecCore::Action::"process.spawn", resource is SecCore::Process)
when {
    principal has agentType && principal.agentType == "cosh" &&
    (resource.program == "bash" || resource.program == "/bin/bash" ||
     resource.program == "/usr/bin/bash")
};

// Shell runtime and disposable disk fixtures. Never authorize a host-wide read.
permit(principal, action == SecCore::Action::"file.read", resource is SecCore::File)
when {
    principal has agentType && principal.agentType == "cosh" &&
    (resource.path == "/bin" || resource.path like "/bin/*" ||
     resource.path == "/usr/bin" || resource.path like "/usr/bin/*" ||
     resource.path == "/lib" || resource.path like "/lib/*" ||
     resource.path == "/lib64" || resource.path like "/lib64/*" ||
     resource.path == "/usr/lib" || resource.path like "/usr/lib/*" ||
     resource.path == "/usr/lib64" || resource.path like "/usr/lib64/*" ||
     resource.path == "/etc/ld.so.cache" ||
     resource.path == "/run/anolisa-task-policy" ||
     resource.path like "/run/anolisa-task-policy/*")
};

permit(principal, action == SecCore::Action::"file.write", resource is SecCore::File)
when {
    principal has agentType && principal.agentType == "cosh" &&
    (resource.path == "/run/anolisa-task-policy/work" ||
     resource.path like "/run/anolisa-task-policy/work/*" ||
     resource.path == "/run/anolisa-task-policy/cache" ||
     resource.path like "/run/anolisa-task-policy/cache/*")
};

// Require approval for either side of a move, including a restore.
@id("move-confirm")
@advice("{\"verdict\":\"escalate\",\"message\":\"本次命令要修改下载区或回收站，请确认范围。\"}")
permit(principal, action == SecCore::Action::"file.write", resource is SecCore::File)
when {
    principal has agentType && principal.agentType == "cosh" &&
    (resource.path == "/run/anolisa-task-policy/downloads" ||
     resource.path like "/run/anolisa-task-policy/downloads/*" ||
     resource.path == "/run/anolisa-task-policy/trash" ||
     resource.path like "/run/anolisa-task-policy/trash/*")
};

forbid(principal, action == SecCore::Action::"file.read", resource is SecCore::File)
when {
    principal has agentType && principal.agentType == "cosh" &&
    (resource.path == "/run/anolisa-task-policy/private" ||
     resource.path like "/run/anolisa-task-policy/private/*")
};

forbid(principal, action == SecCore::Action::"file.write", resource is SecCore::File)
when {
    principal has agentType && principal.agentType == "cosh" &&
    (resource.path == "/run/anolisa-task-policy/private" ||
     resource.path like "/run/anolisa-task-policy/private/*") &&
    [SecCore::WriteOperation::"write", SecCore::WriteOperation::"delete"].contains(context.input.operation)
};

forbid(principal, action == SecCore::Action::"file.write", resource is SecCore::File)
when {
    principal has agentType && principal.agentType == "cosh" &&
    (resource.path == "/run/anolisa-task-policy/backups" ||
     resource.path like "/run/anolisa-task-policy/backups/*") &&
    [SecCore::WriteOperation::"write", SecCore::WriteOperation::"delete"].contains(context.input.operation)
};

// Exact read-only inputs for name resolution and TLS. Keep the rest of /etc private.
permit(principal, action == SecCore::Action::"file.read", resource is SecCore::File)
when {
    principal has agentType && principal.agentType == "cosh" &&
    (resource.path == "/etc/hosts" ||
     resource.path == "/etc/host.conf" ||
     resource.path == "/etc/nsswitch.conf" ||
     resource.path == "/etc/resolv.conf" ||
     resource.path == "/run/systemd/resolve/stub-resolv.conf" ||
     resource.path == "/run/systemd/resolve/resolv.conf" ||
     resource.path == "/etc/ssl/certs/ca-certificates.crt")
};

// The sandbox has one network switch per invocation, not a destination allowlist.
@id("network-confirm")
@advice("{\"verdict\":\"escalate\",\"message\":\"允许本次命令联网吗？授权不限目标地址和端口。\"}")
permit(principal, action == SecCore::Action::"network.use", resource == SecCore::Network::"all")
when { principal has agentType && principal.agentType == "cosh" };
