import { timingSafeEqual } from 'node:crypto';
import { createServer, type Server } from 'node:http';
import { QueueAdapterMem } from '../adapters/queue-mem';
import type { QueueAdapter } from '../adapters/queue';
import type { QueueStartup } from '../bootstrap/build-async-job-infrastructure';

export function renderQueueMetrics(startup: QueueStartup, queue: QueueAdapter): string {
  const labels = JSON.stringify;
  const memory = process.memoryUsage();
  const result = [
    '# TYPE sos_gateway_queue_startup_info gauge',
    `sos_gateway_queue_startup_info{primary=${labels(startup.primary)},secondary=${labels(startup.secondary)},active=${labels(startup.active)},outcome=${labels(startup.outcome)}} 1`,
    '# TYPE sos_gateway_process_resident_memory_bytes gauge',
    `sos_gateway_process_resident_memory_bytes ${memory.rss}`,
    '# TYPE sos_gateway_process_heap_used_bytes gauge',
    `sos_gateway_process_heap_used_bytes ${memory.heapUsed}`,
  ];
  if (queue instanceof QueueAdapterMem) {
    const { pending, active } = queue.getUsage();
    result.push(
      '# TYPE sos_gateway_queue_memory_jobs gauge',
      `sos_gateway_queue_memory_jobs{state="pending"} ${pending}`,
      `sos_gateway_queue_memory_jobs{state="active"} ${active}`,
    );
  }
  return `${result.join('\n')}\n`;
}

export async function startQueueMetricsServer(options: {
  port: number;
  token: string;
  startup: QueueStartup;
  queue: QueueAdapter;
}): Promise<Server> {
  const authorized = Buffer.from(`Bearer ${options.token}`);
  const server = createServer((request, response) => {
    if (request.method !== 'GET' || request.url !== '/metrics') {
      response.writeHead(404).end();
      return;
    }
    const presented = Buffer.from(request.headers.authorization || '');
    if (presented.length !== authorized.length || !timingSafeEqual(presented, authorized)) {
      response.writeHead(401, { 'WWW-Authenticate': 'Bearer' }).end();
      return;
    }
    response.writeHead(200, { 'Content-Type': 'text/plain; version=0.0.4; charset=utf-8', 'Cache-Control': 'no-store' });
    response.end(renderQueueMetrics(options.startup, options.queue));
  });
  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(options.port, '0.0.0.0', () => {
      server.off('error', reject);
      resolve();
    });
  });
  return server;
}
