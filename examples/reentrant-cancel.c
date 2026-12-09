/*
 * Ends a capture the way fprintd ends an action whose D-Bus client vanished:
 * cancel it from inside a main-loop callback, spin the main loop right there
 * until the action has finished, then close the device synchronously. A
 * driver that waits inside a nested main loop deadlocks here, because the
 * step that has to finish is stuck on the stack below the spinning caller.
 *
 *   reentrant-cancel [wait|lift] [delay_ms]
 *
 * wait: cancel delay_ms after the sensor starts waiting for a finger.
 * lift: cancel delay_ms after a finger is seen (with GX_TEST_FAKE_TOUCH this
 *       lands in the wait for the finger to lift).
 * Exit 0 = closed cleanly, 1 = error, 2 = deadlock (gave up after 10 s).
 */
#include <libfprint/fprint.h>
#include <glib.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

typedef struct
{
  FpDevice     *dev;
  GCancellable *cancel;
  GMainLoop    *loop;
  FpFingerStatusFlags trigger;
  guint         delay_ms;
  gboolean      armed;
  gboolean      done;
  int           ret;
} Ctx;

static void
capture_cb (GObject *src, GAsyncResult *res, gpointer data)
{
  Ctx *c = data;
  g_autoptr(GError) error = NULL;
  g_autoptr(FpImage) img = fp_device_capture_finish (FP_DEVICE (src), res, &error);

  g_print ("capture ended: %s\n", error ? error->message : "got an image");
  c->done = TRUE;
}

static gboolean
cancel_and_spin (gpointer data)
{
  Ctx *c = data;
  g_autoptr(GError) error = NULL;
  gint64 give_up = g_get_monotonic_time () + 10 * G_USEC_PER_SEC;

  g_print ("cancelling from a callback, spinning until the capture ends\n");
  g_cancellable_cancel (c->cancel);
  while (!c->done)
    {
      if (g_get_monotonic_time () > give_up)
        {
          g_print ("DEADLOCK: the cancelled capture never ended\n");
          exit (2);
        }
      g_main_context_iteration (NULL, FALSE);
      g_usleep (1000);
    }
  if (fp_device_close_sync (c->dev, NULL, &error))
    {
      g_print ("closed cleanly\n");
    }
  else
    {
      g_print ("close failed: %s\n", error->message);
      c->ret = 1;
    }
  g_main_loop_quit (c->loop);
  return G_SOURCE_REMOVE;
}

static void
on_finger_status (FpDevice *dev, GParamSpec *pspec, Ctx *c)
{
  if (!c->armed && (fp_device_get_finger_status (dev) & c->trigger))
    {
      c->armed = TRUE;
      g_timeout_add (c->delay_ms, cancel_and_spin, c);
    }
}

int
main (int argc, char **argv)
{
  g_autoptr(FpContext) ctx = fp_context_new ();
  g_autoptr(GError) error = NULL;
  GPtrArray *devices;
  Ctx c = { 0 };

  alarm (30); /* a deadlock inside close_sync must not hang forever either */
  c.trigger = argc > 1 && strcmp (argv[1], "lift") == 0 ?
              FP_FINGER_STATUS_PRESENT : FP_FINGER_STATUS_NEEDED;
  c.delay_ms = argc > 2 ? (guint) atoi (argv[2]) : 300;
  c.loop = g_main_loop_new (NULL, FALSE);
  c.cancel = g_cancellable_new ();

  devices = fp_context_get_devices (ctx);
  if (!devices || devices->len == 0)
    {
      g_print ("no fingerprint device\n");
      return 1;
    }
  c.dev = g_ptr_array_index (devices, 0);
  if (!fp_device_open_sync (c.dev, NULL, &error))
    {
      g_print ("open failed: %s\n", error->message);
      return 1;
    }
  g_signal_connect (c.dev, "notify::finger-status",
                    G_CALLBACK (on_finger_status), &c);
  fp_device_capture (c.dev, TRUE, c.cancel, capture_cb, &c);
  g_main_loop_run (c.loop);
  g_object_unref (c.cancel);
  g_main_loop_unref (c.loop);
  return c.ret;
}
