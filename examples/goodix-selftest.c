/*
 * No-finger self-test for an installed or freshly built driver: open the
 * first fingerprint device, start a capture and wait until the sensor is
 * armed (this runs the whole start-up path: USB, firmware check, pairing key,
 * TLS handshake, calibration), then cancel and close. Used by install.sh
 * before switching fprintd over, so a sensor the driver cannot handle is
 * found before anything on the system changes.
 *
 *   goodix-selftest [timeout_s]
 *
 * Exit 0 = armed and closed cleanly, 1 = failed (reason printed),
 * 2 = no fingerprint device, 3 = timed out.
 */
#include <libfprint/fprint.h>
#include <glib.h>
#include <stdlib.h>

typedef struct
{
  FpDevice     *dev;
  GCancellable *cancel;
  GMainLoop    *loop;
  gboolean      armed;
  gboolean      timed_out;
  int           ret;
} Ctx;

static void
capture_cb (GObject *src, GAsyncResult *res, gpointer data)
{
  Ctx *c = data;
  g_autoptr(GError) error = NULL;
  g_autoptr(FpImage) img = fp_device_capture_finish (FP_DEVICE (src), res, &error);

  if (c->timed_out)
    {
      g_print ("FAIL: the sensor did not get ready in time\n");
      c->ret = 3;
    }
  else if (!c->armed)
    {
      g_print ("FAIL: %s\n", error ? error->message : "capture ended early");
      c->ret = 1;
    }
  else if (img)
    {
      g_print ("note: a finger was on the sensor; that is fine\n");
    }
  g_main_loop_quit (c->loop);
}

static void
on_finger_status (FpDevice *dev, GParamSpec *pspec, Ctx *c)
{
  if (!c->armed && (fp_device_get_finger_status (dev) & FP_FINGER_STATUS_NEEDED))
    {
      c->armed = TRUE;
      g_print ("sensor ready (waiting for a finger)\n");
      g_cancellable_cancel (c->cancel);
    }
}

static gboolean
on_timeout (gpointer data)
{
  Ctx *c = data;

  c->timed_out = TRUE;
  g_cancellable_cancel (c->cancel);
  return G_SOURCE_REMOVE;
}

int
main (int argc, char **argv)
{
  g_autoptr(FpContext) ctx = fp_context_new ();
  g_autoptr(GError) error = NULL;
  GPtrArray *devices;
  guint timeout_s = argc > 1 ? (guint) atoi (argv[1]) : 45;
  Ctx c = { 0 };

  c.loop = g_main_loop_new (NULL, FALSE);
  c.cancel = g_cancellable_new ();

  devices = fp_context_get_devices (ctx);
  if (!devices || devices->len == 0)
    {
      g_print ("FAIL: no supported fingerprint device found\n");
      return 2;
    }
  c.dev = g_ptr_array_index (devices, 0);
  g_print ("device: %s (driver %s)\n", fp_device_get_name (c.dev),
           fp_device_get_driver (c.dev));
  if (!fp_device_open_sync (c.dev, NULL, &error))
    {
      g_print ("FAIL: could not open the device: %s\n", error->message);
      return 1;
    }
  g_signal_connect (c.dev, "notify::finger-status",
                    G_CALLBACK (on_finger_status), &c);
  g_timeout_add_seconds (timeout_s, on_timeout, &c);
  fp_device_capture (c.dev, TRUE, c.cancel, capture_cb, &c);
  g_main_loop_run (c.loop);

  if (!fp_device_close_sync (c.dev, NULL, &error))
    {
      g_print ("FAIL: could not close the device: %s\n", error->message);
      c.ret = c.ret ? c.ret : 1;
    }
  if (c.ret == 0)
    g_print ("OK: the driver works with this sensor\n");
  g_object_unref (c.cancel);
  g_main_loop_unref (c.loop);
  return c.ret;
}
