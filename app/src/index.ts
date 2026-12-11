import { createServer } from 'node:http';
import type { IncomingMessage, ServerResponse } from 'node:http';

type Response = ServerResponse & { send: (body: string) => void };
type Handler = (req: IncomingMessage, res: Response) => void;

// Minimal HTTP router so the sample app has no runtime dependencies.
function createApp() {
  const routes = new Map<string, Handler>();

  return {
    get(path: string, handler: Handler) {
      routes.set(path, handler);
    },
    listen(port: number, callback?: () => void) {
      return createServer((req, nativeRes) => {

        let path: string;
        
        try{
          path = new URL(req.url ?? '/', 'http://localhost').pathname;
        }
        catch{
          nativeRes.writeHead(400,{'Content-Type': 'text/plain;charset=utf-8'});
          nativeRes.end('Bad Request');
          return;
        }
        
        const handler = req.method === 'GET' ? routes.get(path) : undefined;

        if (!handler) {
          nativeRes.writeHead(404, {'Content-Type': 'text/plain;charset=utf-8'});
          nativeRes.end('Not Found');
          return;
        }

        const res = nativeRes as Response;
        res.send = (body: string) => {
          res.setHeader('Content-Type', 'text/plain;charset=utf-8');
          res.end(body);
        };
        handler(req, res);
      }).listen(port,'0.0.0.0', callback);
    },
  };
}

const app = createApp();
const port = 3000;

app.get('/', (_req, res) => {
  res.send('Hello, World!');
});

app.get('/health', (_req, res) => {
  res.send('ok');
});

const server = app.listen(port, () => {
  console.log(`App running at http://localhost:${port}`);
});

server.on('error', (error: NodeJS.ErrnoException) => {
  console.error(`HTTP server error on port ${port}: ${error.code ?? 'UNKNOWN'} — ${error.message}`);
  process.exit(1);
});

const SHUTDOWN_TIMEOUT_MS = 50_000; 
let shuttingDown = false;

function shutdown(signal: NodeJS.Signals) {
  if (shuttingDown) return;
  shuttingDown = true;
  console.log(`Received ${signal}, shutting down server...`);

  const timeout = setTimeout(() => {
    console.error('Shutdown timeout reached, forcing exit.');
    process.exit(1);
  }, SHUTDOWN_TIMEOUT_MS);

  timeout.unref();
  
  server.close((err) => {
    clearTimeout(timeout);
    if (err) {
      console.error('Error during server shutdown:', err);
      process.exit(1);
    } else {
      console.log('Server shut down gracefully.');
      process.exit(0);
    }
  });
}

process.on('SIGINT', () => shutdown('SIGINT'));
process.on('SIGTERM', () => shutdown('SIGTERM'));
