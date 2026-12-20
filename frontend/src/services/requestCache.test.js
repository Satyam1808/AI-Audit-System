import { cachedGet, clearGetCache } from './requestCache';

beforeEach(clearGetCache);

test('coalesces equivalent params and respects scope and explicit refresh', async () => {
  const client = { get: jest.fn().mockResolvedValue({ data: 'fixture' }) };
  const a = { params: { project: 'a', type: 'html' } };
  const b = { params: { type: 'html', project: 'a' } };
  await Promise.all([cachedGet(client, '/test', a), cachedGet(client, '/test', b)]);
  await cachedGet(client, '/test', a);
  expect(client.get).toHaveBeenCalledTimes(1);
  await cachedGet(client, '/test', b, 0);
  await cachedGet(client, '/test', { params: { project: 'b' } });
  expect(client.get).toHaveBeenCalledTimes(3);
});

test('late responses cannot repopulate a cleared cache', async () => {
  let finish;
  const client = { get: jest.fn().mockImplementationOnce(() => new Promise(resolve => { finish = resolve; }))
    .mockResolvedValue({ data: 'new' }) };
  const pending = cachedGet(client, '/test');
  await Promise.resolve();
  clearGetCache();
  finish({ data: 'old' });
  await pending;
  expect((await cachedGet(client, '/test')).data).toBe('new');
});

test('failed responses are retried and least recently used pages are evicted', async () => {
  const client = { get: jest.fn().mockRejectedValueOnce(new Error('unavailable')).mockResolvedValue({ data: 'ok' }) };
  await expect(cachedGet(client, '/0')).rejects.toThrow('unavailable');
  for (let i = 0; i < 81; i += 1) await cachedGet(client, '/' + i);
  await cachedGet(client, '/80');
  await cachedGet(client, '/0');
  expect(client.get).toHaveBeenCalledTimes(83);
});
