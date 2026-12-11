package main

/*
#cgo pkg-config: gtk+-3.0 webkit2gtk-4.1
#include <stdlib.h>
#include <string.h>
#include <gtk/gtk.h>
#include <webkit2/webkit2.h>

static char *allowed;

// The window shows the app's own pages only: other navigation and new windows are refused.
static gboolean decide(WebKitWebView *v, WebKitPolicyDecision *d, WebKitPolicyDecisionType type, gpointer _) {
	if (type == WEBKIT_POLICY_DECISION_TYPE_NAVIGATION_ACTION) {
		WebKitNavigationAction *a = webkit_navigation_policy_decision_get_navigation_action(WEBKIT_NAVIGATION_POLICY_DECISION(d));
		const char *uri = webkit_uri_request_get_uri(webkit_navigation_action_get_request(a));
		if (strncmp(uri, allowed, strlen(allowed)) == 0) return FALSE;
	} else if (type != WEBKIT_POLICY_DECISION_TYPE_NEW_WINDOW_ACTION) {
		return FALSE;
	}
	webkit_policy_decision_ignore(d);
	return TRUE;
}

// Desktop notifications are the only permission granted.
static gboolean permission(WebKitWebView *v, WebKitPermissionRequest *r, gpointer _) {
	if (WEBKIT_IS_NOTIFICATION_PERMISSION_REQUEST(r)) webkit_permission_request_allow(r);
	else webkit_permission_request_deny(r);
	return TRUE;
}

static void title(WebKitWebView *v, GParamSpec *_, GtkWindow *w) {
	const char *t = webkit_web_view_get_title(v);
	gtk_window_set_title(w, t && *t ? t : "Palagos");
}

static void run(const char *uri, const char *prefix) {
	allowed = g_strdup(prefix);
	gtk_init(NULL, NULL);
	GtkWidget *w = gtk_window_new(GTK_WINDOW_TOPLEVEL);
	gtk_window_set_title(GTK_WINDOW(w), "Palagos");
	gtk_window_set_default_size(GTK_WINDOW(w), 1100, 720);
	// Ephemeral: no cache, cookies or storage on disk, so messages are never written there.
	WebKitWebView *v = WEBKIT_WEB_VIEW(webkit_web_view_new_with_context(webkit_web_context_new_ephemeral()));
	// PALAGOS_DEBUG=1 prints the page's console messages.
	webkit_settings_set_enable_write_console_messages_to_stdout(webkit_web_view_get_settings(v), g_getenv("PALAGOS_DEBUG") != NULL);
	g_signal_connect(v, "decide-policy", G_CALLBACK(decide), NULL);
	g_signal_connect(v, "permission-request", G_CALLBACK(permission), NULL);
	g_signal_connect(v, "notify::title", G_CALLBACK(title), w);
	g_signal_connect(w, "destroy", G_CALLBACK(gtk_main_quit), NULL);
	gtk_container_add(GTK_CONTAINER(w), GTK_WIDGET(v));
	webkit_web_view_load_uri(v, uri);
	gtk_widget_show_all(w);
	gtk_main();
}
*/
import "C"

import (
	"net/url"
	"runtime"
	"unsafe"
)

func init() { runtime.LockOSThread() } // GTK runs on the main thread

// window shows uri in a native window until the user closes it.
func window(uri string) {
	prefix := uri
	if u, err := url.Parse(uri); err == nil && u.Scheme == "http" {
		prefix = "http://" + u.Host + "/"
	}
	cURI, cPrefix := C.CString(uri), C.CString(prefix)
	defer C.free(unsafe.Pointer(cURI))
	defer C.free(unsafe.Pointer(cPrefix))
	C.run(cURI, cPrefix)
}
