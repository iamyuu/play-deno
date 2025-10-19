import { sign, verify } from 'hono/jwt'
import { createFactory } from 'hono/factory'
import { faker } from 'faker'
import { sequence, oneOf, withPrev, build as generateMock } from 'mimicry';
import type { ContentfulStatusCode } from 'hono/utils/http-status';

const JWT_SECRET = 'T0pSd<cret27!'

const isAppError = (error: unknown): error is AppError => error instanceof AppError
class AppError extends Error {
  status: ContentfulStatusCode
  constructor(message: string, status: ContentfulStatusCode = 500) {
    super(message)
    this.name = 'AppError'
    this.status = status
  }
}

class ResourceNotFoundError extends AppError {
  constructor() {
    super('Resource not found in the database', 404)
  }
}

class UnauthorizedError extends AppError {
  constructor() {
    super('Unauthorized access', 401)
  }
}

const taskMockBuilder = generateMock({
  fields: {
    id: sequence(),
    userId: oneOf([1, 2, 3]),
    title: () => faker.lorem.sentence({ min: 3, max: 9 }),
    status: oneOf(['pending', 'in-progress', 'completed', 'archived']),
    createdAt: withPrev((prevAt?: string) => {
      const prevDate = prevAt ? new Date(prevAt) : new Date()
      const newDate = new Date(prevDate.getTime() + faker.number.int({ min: 60000, max: 86400000 }))
      return newDate.toISOString()
    }),
  },
});

class DB {
  users = [
    { id: 1, username: 'john', name: 'John Doe' },
    { id: 2, username: 'mark', name: 'Mark Doe' },
    { id: 3, username: 'jane', name: 'Jane Doe' },
  ]

  tasks = taskMockBuilder.many(150)

  getUserByIfd(userId: number) {
    const user = this.users.find(user => user.id === userId)
    if (!user) throw new ResourceNotFoundError()
    return user
  }

  getUserByUsername(username: string) {
    const user = this.users.find(user => user.username === username)
    if (!user) throw new ResourceNotFoundError()
    return user
  }

  getTaskByUserId(userId: number) {
    const tasks = this.tasks.filter(task => task.userId === userId)
    return tasks ?? []
  }

  withPagination<T>(data: T[], page: number, perPage: number) {
    const start = (page - 1) * perPage
    const end = start + perPage
    const rows = data.slice(start, end)
    return {
      rows,
      meta: {
        total: data.length,
        page,
        perPage,
        totalPages: Math.ceil(data.length / perPage),
      }
    }
  }
}

interface AppEnv {
  Variables: {
    auth: {
      user: typeof DB.prototype.users[number]
    }
    logger: typeof logger
  }
}

const { createApp, createMiddleware } = createFactory<AppEnv>()

const db = new DB()
const app = createApp()
const logger = console

app.use(async (c, next) => {
  c.set('logger', logger)
  const start = Date.now()
  await next()
  const ms = Date.now() - start
  logger.log(`${c.req.method} ${c.req.url} - ${ms}ms`)
})

app.notFound(c => c.json({ message: 'Not Found' }, 404))
app.onError((error, c) => {
  const reason = isAppError(error) ? error.message : 'Internal Server Error'
  const status = isAppError(error) ? error.status : 500
  return c.json({ message: reason }, status)
})

const auth = createMiddleware(async (c, next) => {
  try {
    // const authHeader = c.req.raw.headers.get('Authorization')
    // const token = authHeader?.split(' ')[1];
    // if (authHeader === null || !token) throw new UnauthorizedError()

    const token = c.req.query('token')
    if (!token) throw new UnauthorizedError()

    c.get('logger').log('[AuthMiddleware] Verifying JWT token')

    const payload = await verify(token, JWT_SECRET)
    if (!payload || !('userId' in payload)) throw new UnauthorizedError()

    c.get('logger').log(`[AuthMiddleware] Authenticated user ID: ${payload.userId}`)

    const user = db.getUserByIfd(Number(payload.userId))
    if (!user) throw new ResourceNotFoundError()

    c.get('logger').log(`[AuthMiddleware] User found: ${user.username}`)
    c.set('auth', { user })

    await next()
  } catch {
    return c.json({ message: 'Unauthorized' }, 401)
  }
})

app.get('/login', async (c) => {
  try {
    const username = c.req.query('username')
    if (!username) throw new ResourceNotFoundError()

    c.get('logger').log(`[AuthService] Login attempt for username: ${username}`)

    const user = db.getUserByUsername(username)
    const token = await sign({ userId: user.id }, JWT_SECRET)

    c.get('logger').log(`[AuthService] User ${username} authenticated successfully`)

    const redirectUrl = c.req.query('redirect')
    if (redirectUrl) {
      c.get('logger').log(`[AuthService] Redirecting to: ${redirectUrl}`)
      return c.redirect(redirectUrl + `?token=${token}`)
    }

    return c.json({ user, token })
  } catch (error) {
    const reason = error instanceof Error ? error.message : 'Bad Request'
    return c.json({ message: reason }, 400)
  }
})

app.get('/task', auth, (c) => {
  const { user } = c.get('auth')
  c.get('logger').log(`[TaskService] Fetching tasks for user: ${user.username}`)

  const tasks = db.withPagination(db.getTaskByUserId(user.id), Number(c.req.query('page') || 1), Number(c.req.query('perPage') || 10))
  c.get('logger').log(`[TaskService] Retrieved ${tasks.rows.length} tasks for user: ${user.username}`)

  return c.json(tasks)
})

Deno.serve(app.fetch)
