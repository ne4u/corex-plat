import { createContext, useContext } from 'react'

export type NotificationType = 'info' | 'success' | 'error' | 'warning'

export interface Notification {
  id: string
  title: string
  message: string
  type: NotificationType
  detail?: string
  createdAt: number
}

export interface TrackedTask {
  notificationId: string
  taskId: number
  title: string
  successMessage?: string
  errorMessage?: string
}

export interface NotificationContextValue {
  notifications: Notification[]
  addNotification: (n: Omit<Notification, 'id' | 'createdAt'>) => string
  updateNotification: (id: string, n: Partial<Omit<Notification, 'id'>>) => void
  removeNotification: (id: string) => void
  trackTask: (taskId: number, notificationId: string, meta?: Partial<TrackedTask>) => void
}

export const NotificationContext = createContext<NotificationContextValue | undefined>(undefined)

export function useNotifications(): NotificationContextValue {
  const ctx = useContext(NotificationContext)
  if (!ctx) {
    throw new Error('useNotifications must be used within a NotificationProvider')
  }
  return ctx
}
