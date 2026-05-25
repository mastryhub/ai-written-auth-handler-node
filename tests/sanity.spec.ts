/**
 * Sanity tests proving the happy path works.
 * Your job: ADD tests for each issue you find.
 */
import request from 'supertest';
import { app } from '../src/server';

describe('happy path', () => {
  it('registers a new user', async () => {
    const r = await request(app)
      .post('/register')
      .send({ email: 'alice@example.com', password: 'correct-horse-battery' });
    expect(r.status).toBe(201);
    expect(r.body.token).toBeDefined();
  });

  it('logs in an existing user', async () => {
    await request(app)
      .post('/register')
      .send({ email: 'bob@example.com', password: 'correct-horse-battery' });
    const r = await request(app)
      .post('/login')
      .send({ email: 'bob@example.com', password: 'correct-horse-battery' });
    expect(r.status).toBe(200);
    expect(r.body.token).toBeDefined();
  });

  it('rejects /me without a token', async () => {
    const r = await request(app).get('/me');
    expect(r.status).toBe(401);
  });
});
