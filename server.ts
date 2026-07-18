/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import express, { Request, Response, NextFunction } from 'express';
import path from 'path';
import http from 'http';
import { createServer as createViteServer } from 'vite';
import { db, hashPassword } from './src/server/db';
import { initWebSocketServer, broadcastProjectUpdate, sendUserNotification } from './src/server/socket';

// Extend Express Request interface
declare global {
  namespace Express {
    interface Request {
      user?: any | null;
    }
  }
}

async function startServer() {
  const app = express();
  const server = http.createServer(app);
  const PORT = 3000;

  app.use(express.json());

  // Auth extraction middleware
  app.use((req: Request, res: Response, next: NextFunction) => {
    const authHeader = req.headers.authorization;
    if (!authHeader || !authHeader.startsWith('Bearer ')) {
      req.user = null;
      return next();
    }
    const token = authHeader.split(' ')[1];
    const session = db.getSession(token);
    if (!session) {
      req.user = null;
      return next();
    }
    const user = db.getUserById(session.userId);
    req.user = user;
    next();
  });

  // Guard middleware
  const requireAuth = (req: Request, res: Response, next: NextFunction) => {
    if (!req.user) {
      return res.status(401).json({ error: 'Unauthorized. Authentication required.' });
    }
    next();
  };

  // --- API ROUTES ---

  // Auth
  app.post('/api/auth/register', (req: Request, res: Response) => {
    try {
      const { email, name, password, role } = req.body;
      if (!email || !name || !password) {
        return res.status(400).json({ error: 'All fields are required.' });
      }
      if (role && role !== 'manager' && role !== 'employee') {
        return res.status(400).json({ error: "Invalid role. Must be 'manager' or 'employee'." });
      }
      if (password.length < 6) {
        return res.status(400).json({ error: 'Password must be at least 6 characters long.' });
      }
      const existing = db.getUserByEmail(email);
      if (existing) {
        return res.status(400).json({ error: 'Email already registered.' });
      }

      const user = db.createUser(email, name, password, role || 'employee');
      const session = db.createSession(user.id);
      res.status(201).json({ user, token: session.id });
    } catch (err: any) {
      res.status(500).json({ error: err.message });
    }
  });

  app.post('/api/auth/login', (req: Request, res: Response) => {
    try {
      const { email, password } = req.body;
      if (!email || !password) {
        return res.status(400).json({ error: 'Email and password are required.' });
      }

      const user = db.getUserByEmail(email);
      if (!user) {
        return res.status(400).json({ error: 'Invalid email or password.' });
      }

      const matchedHash = hashPassword(password, user.salt);
      if (matchedHash !== user.passwordHash) {
        return res.status(400).json({ error: 'Invalid email or password.' });
      }

      const session = db.createSession(user.id);
      const { passwordHash: _, salt: __, ...safeUser } = user;
      res.json({ user: safeUser, token: session.id });
    } catch (err: any) {
      res.status(500).json({ error: err.message });
    }
  });

  app.get('/api/auth/me', requireAuth, (req: Request, res: Response) => {
    res.json({ user: req.user });
  });

  app.post('/api/auth/logout', (req: Request, res: Response) => {
    const authHeader = req.headers.authorization;
    if (authHeader && authHeader.startsWith('Bearer ')) {
      const token = authHeader.split(' ')[1];
      db.deleteSession(token);
    }
    res.json({ success: true });
  });

  // Projects
  app.get('/api/projects', requireAuth, (req: Request, res: Response) => {
    try {
      const projects = db.getProjects(req.user.id);
      res.json(projects);
    } catch (err: any) {
      res.status(500).json({ error: err.message });
    }
  });

  app.post('/api/projects', requireAuth, (req: Request, res: Response) => {
    try {
      const { name, description } = req.body;
      if (!name) {
        return res.status(400).json({ error: 'Project name is required.' });
      }
      const result = db.createProject(name, description || '', req.user.id);
      res.status(201).json(result);
    } catch (err: any) {
      res.status(500).json({ error: err.message });
    }
  });

  app.get('/api/projects/:id', requireAuth, (req: Request, res: Response) => {
    try {
      const project = db.getProjectById(req.params.id);
      if (!project) {
        return res.status(404).json({ error: 'Project not found' });
      }
      // Check permission
      if (project.ownerId !== req.user.id && !project.members.includes(req.user.id)) {
        return res.status(403).json({ error: 'Forbidden. You are not a member of this project.' });
      }

      const columns = db.getColumns(project.id);
      const tasks = db.getTasks(project.id);
      const members = db.getProjectMembers(project.id);

      res.json({ project, columns, tasks, members });
    } catch (err: any) {
      res.status(500).json({ error: err.message });
    }
  });

  // Project Collaboration: Add team members
  app.post('/api/projects/:id/members', requireAuth, (req: Request, res: Response) => {
    try {
      const project = db.getProjectById(req.params.id);
      if (!project) {
        return res.status(404).json({ error: 'Project not found.' });
      }
      if (project.ownerId !== req.user.id && !project.members.includes(req.user.id)) {
        return res.status(403).json({ error: 'Forbidden. Only members can add other team members.' });
      }

      const { email } = req.body;
      if (!email) {
        return res.status(400).json({ error: 'Email is required.' });
      }

      const addedUser = db.addProjectMember(project.id, email);

      // Create a notification for the added user
      if (addedUser.id !== req.user.id) {
        const notif = db.createNotification(
          addedUser.id,
          'Added to Board',
          `You have been added to the project board "${project.name}" by ${req.user.name}.`,
          project.id,
          null
        );
        sendUserNotification(addedUser.id, notif);
      }

      // Broadcast project update
      const updatedMembers = db.getProjectMembers(project.id);
      broadcastProjectUpdate(project.id, 'members_updated', { members: updatedMembers });

      res.json({ success: true, user: addedUser });
    } catch (err: any) {
      res.status(400).json({ error: err.message });
    }
  });

  // Columns API
  app.post('/api/projects/:id/columns', requireAuth, (req: Request, res: Response) => {
    try {
      const { name } = req.body;
      if (!name) return res.status(400).json({ error: 'Column name is required.' });
      const column = db.createColumn(req.params.id, name);

      // Broadcast
      const columns = db.getColumns(req.params.id);
      broadcastProjectUpdate(req.params.id, 'columns_updated', { columns });

      res.status(201).json(column);
    } catch (err: any) {
      res.status(500).json({ error: err.message });
    }
  });

  app.put('/api/projects/:id/columns/:colId', requireAuth, (req: Request, res: Response) => {
    try {
      const { name } = req.body;
      const column = db.updateColumn(req.params.id, req.params.colId, name);

      // Broadcast
      const columns = db.getColumns(req.params.id);
      broadcastProjectUpdate(req.params.id, 'columns_updated', { columns });

      res.json(column);
    } catch (err: any) {
      res.status(500).json({ error: err.message });
    }
  });

  app.delete('/api/projects/:id/columns/:colId', requireAuth, (req: Request, res: Response) => {
    try {
      db.deleteColumn(req.params.id, req.params.colId);

      // Broadcast columns and tasks (tasks are deleted or moved when column is deleted)
      const columns = db.getColumns(req.params.id);
      const tasks = db.getTasks(req.params.id);
      broadcastProjectUpdate(req.params.id, 'columns_deleted', { columns, tasks });

      res.json({ success: true });
    } catch (err: any) {
      res.status(500).json({ error: err.message });
    }
  });

  // Tasks API
  app.post('/api/projects/:id/tasks', requireAuth, (req: Request, res: Response) => {
    try {
      const { columnId, title, description, assigneeId, priority, dueDate, tags } = req.body;
      if (!columnId || !title) {
        return res.status(400).json({ error: 'Column ID and title are required.' });
      }

      const task = db.createTask(req.params.id, columnId, req.user.id, {
        title,
        description,
        assigneeId,
        priority,
        dueDate,
        tags,
      });

      // Notify the assignee if assigned and assignee is not creator
      if (assigneeId && assigneeId !== req.user.id) {
        const project = db.getProjectById(req.params.id);
        const notif = db.createNotification(
          assigneeId,
          'Task Assigned',
          `You have been assigned to task "${task.title}" in board "${project?.name || ''}" by ${req.user.name}.`,
          req.params.id,
          task.id
        );
        sendUserNotification(assigneeId, notif);
      }

      // Broadcast
      const tasks = db.getTasks(req.params.id);
      broadcastProjectUpdate(req.params.id, 'tasks_updated', { tasks });

      res.status(201).json(task);
    } catch (err: any) {
      res.status(500).json({ error: err.message });
    }
  });

  app.put('/api/projects/:id/tasks/:taskId', requireAuth, (req: Request, res: Response) => {
    try {
      const existingTask = db.getTasks(req.params.id).find(t => t.id === req.params.taskId);
      if (!existingTask) {
        return res.status(404).json({ error: 'Task not found.' });
      }

      const updatedTask = db.updateTask(req.params.id, req.params.taskId, req.body);

      // Notify assignee if assignee changed and new assignee is not current user
      if (req.body.assigneeId && req.body.assigneeId !== existingTask.assigneeId && req.body.assigneeId !== req.user.id) {
        const project = db.getProjectById(req.params.id);
        const notif = db.createNotification(
          req.body.assigneeId,
          'Task Assigned',
          `You have been assigned to task "${updatedTask.title}" in board "${project?.name || ''}" by ${req.user.name}.`,
          req.params.id,
          updatedTask.id
        );
        sendUserNotification(req.body.assigneeId, notif);
      }

      // Broadcast
      const tasks = db.getTasks(req.params.id);
      broadcastProjectUpdate(req.params.id, 'tasks_updated', { tasks });

      res.json(updatedTask);
    } catch (err: any) {
      res.status(500).json({ error: err.message });
    }
  });

  app.delete('/api/projects/:id/tasks/:taskId', requireAuth, (req: Request, res: Response) => {
    try {
      db.deleteTask(req.params.id, req.params.taskId);

      // Broadcast
      const tasks = db.getTasks(req.params.id);
      broadcastProjectUpdate(req.params.id, 'tasks_updated', { tasks });

      res.json({ success: true });
    } catch (err: any) {
      res.status(500).json({ error: err.message });
    }
  });

  // Comments API
  app.get('/api/projects/:id/tasks/:taskId/comments', requireAuth, (req: Request, res: Response) => {
    try {
      const comments = db.getComments(req.params.taskId);
      res.json(comments);
    } catch (err: any) {
      res.status(500).json({ error: err.message });
    }
  });

  app.post('/api/projects/:id/tasks/:taskId/comments', requireAuth, (req: Request, res: Response) => {
    try {
      const { content } = req.body;
      if (!content) return res.status(400).json({ error: 'Comment content cannot be empty.' });

      const comment = db.createComment(req.params.id, req.params.taskId, req.user.id, content);
      
      // Let's create notifications for task assignee/creator if they are different from comment writer
      const task = db.getTasks(req.params.id).find(t => t.id === req.params.taskId);
      if (task) {
        const project = db.getProjectById(req.params.id);
        const recipients = new Set<string>();
        if (task.creatorId !== req.user.id) recipients.add(task.creatorId);
        if (task.assigneeId && task.assigneeId !== req.user.id) recipients.add(task.assigneeId);

        recipients.forEach(userId => {
          const notif = db.createNotification(
            userId,
            'New Comment',
            `${req.user.name} commented on "${task.title}": "${content.slice(0, 30)}${content.length > 30 ? '...' : ''}"`,
            req.params.id,
            task.id
          );
          sendUserNotification(userId, notif);
        });
      }

      // Broadcast comment added
      broadcastProjectUpdate(req.params.id, 'comment_added', { taskId: req.params.taskId, comment });

      res.status(201).json(comment);
    } catch (err: any) {
      res.status(500).json({ error: err.message });
    }
  });

  // Notifications API
  app.get('/api/notifications', requireAuth, (req: Request, res: Response) => {
    try {
      const notifications = db.getNotifications(req.user.id);
      res.json(notifications);
    } catch (err: any) {
      res.status(500).json({ error: err.message });
    }
  });

  app.post('/api/notifications/read', requireAuth, (req: Request, res: Response) => {
    try {
      db.markNotificationsAsRead(req.user.id);
      res.json({ success: true });
    } catch (err: any) {
      res.status(500).json({ error: err.message });
    }
  });

  // --- VITE MIDDLEWARE ---

  if (process.env.NODE_ENV !== 'production') {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.join(process.cwd(), 'dist');
    app.use(express.static(distPath));
    // Serve client router fallback
    app.get('*', (req: Request, res: Response) => {
      res.sendFile(path.join(distPath, 'index.html'));
    });
  }

  // Bind WebSocket server to HTTP server upgrade lifecycle
  initWebSocketServer(server);

  server.listen(PORT, '0.0.0.0', () => {
    console.log(`Server running on http://localhost:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Fatal server boot failure:', err);
});
