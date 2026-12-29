// Copyright 2025 Connecting Solution & Applications Ltd under the Apache License, Version 2.0.

import { createTaskService } from 'tasks-core-node-ts';
import { TaskManager, type RegisteredTaskSearchAuthorizer } from '../../managers/TaskManager';
import type { ITenantsManager } from '../../managers/ITenantsManager';

export function buildUnidManagers(options: { tenantManager: ITenantsManager; authorizeRegisteredTaskSearch?: RegisteredTaskSearchAuthorizer }) {
  const { tenantManager, authorizeRegisteredTaskSearch } = options;
  const taskService = createTaskService({ defaultChannels: ['phone'] });
  const taskManager = new TaskManager({ taskService, tenantsCacheManager: tenantManager, authorizeRegisteredTaskSearch });

  return { taskService, taskManager };
}
