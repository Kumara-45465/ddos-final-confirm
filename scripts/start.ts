// Cross-platform production start (works in Windows PowerShell too).
process.env.NODE_ENV = 'production';
await import('../server.ts');
