package ee.forgr.biometric;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertThrows;

import android.app.Activity;
import android.content.Context;
import android.content.Intent;
import androidx.activity.result.ActivityResult;
import androidx.appcompat.app.AppCompatActivity;
import androidx.appcompat.widget.ResourceManagerInternal;
import com.getcapacitor.JSObject;
import com.getcapacitor.PluginCall;
import org.junit.After;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.Robolectric;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.RuntimeEnvironment;
import org.robolectric.android.controller.ActivityController;
import org.robolectric.annotation.Config;
import org.robolectric.util.ReflectionHelpers;
import org.robolectric.util.ReflectionHelpers.ClassParameter;

/** Only one prompt may be open, and a prompt that ends without a result must not block later ones. */
@RunWith(RobolectricTestRunner.class)
@Config(sdk = 28)
public class NativeBiometricAuthActivityTest {

    private static final String BUSY = "Another biometric activity is already in progress";

    private final TestPlugin plugin = new TestPlugin();

    @After
    public void tearDown() {
        deliverResult();
    }

    @Test
    public void secondPromptIsRejectedUntilTheFirstDeliversItsResult() throws Exception {
        assertStarts();
        assertEquals(BUSY, verifyIdentity(plugin).rejection);

        deliverResult();

        assertStarts();
    }

    @Test
    public void promptDestroyedWithoutResult_allowsNextPrompt() throws Exception {
        Intent request = assertStarts();

        destroyAuthActivity(request, false);

        assertStarts();
    }

    @Test
    public void promptRecreatedForConfigurationChange_staysInProgress() throws Exception {
        Intent request = assertStarts();

        destroyAuthActivity(request, true);

        assertEquals(BUSY, verifyIdentity(plugin).rejection);
    }

    @Test
    public void lateDestroyOfFinishedPrompt_keepsNewerPromptInProgress() throws Exception {
        Intent first = assertStarts();
        deliverResult();
        assertStarts();

        destroyAuthActivity(first, false);

        assertEquals(BUSY, verifyIdentity(plugin).rejection);
    }

    @Test
    public void hostFinishedBeforePromptWasCreated_allowsNextPrompt() throws Exception {
        assertStarts();

        plugin.host.finish();
        plugin.handleOnDestroy();

        assertStarts();
    }

    @Test
    public void hostRecreatedWhilePromptIsOpen_staysInProgress() throws Exception {
        assertStarts();

        plugin.handleOnDestroy();

        assertEquals(BUSY, verifyIdentity(plugin).rejection);
    }

    @Test
    public void failedLaunch_allowsNextPrompt() throws Exception {
        plugin.launchFailure = new IllegalStateException("launch failed");
        assertThrows(IllegalStateException.class, () -> verifyIdentity(plugin));
        plugin.launchFailure = null;

        assertStarts();
    }

    private Intent assertStarts() throws Exception {
        plugin.launched = null;
        assertNull(verifyIdentity(plugin).rejection);
        assertNotNull(plugin.launched);
        return plugin.launched;
    }

    private static RecordingCall verifyIdentity(TestPlugin plugin) throws Exception {
        RecordingCall call = new RecordingCall();
        plugin.verifyIdentity(call);
        return call;
    }

    private void deliverResult() {
        ReflectionHelpers.callInstanceMethod(
            NativeBiometric.class,
            plugin,
            "verifyResult",
            ClassParameter.from(PluginCall.class, new RecordingCall()),
            ClassParameter.from(ActivityResult.class, new ActivityResult(Activity.RESULT_CANCELED, null))
        );
    }

    private static void destroyAuthActivity(Intent request, boolean changingConfigurations) {
        // Library resources are not packaged for unit tests, so skip the AppCompat check that loads one.
        ReflectionHelpers.setField(ResourceManagerInternal.get(), "mHasCheckedVectorDrawableSetup", true);
        ActivityController<PromptlessAuthActivity> controller = Robolectric.buildActivity(PromptlessAuthActivity.class, request).create();
        ReflectionHelpers.setField(Activity.class, controller.get(), "mChangingConfigurations", changingConfigurations);
        controller.destroy();
    }

    /** Runs the activity lifecycle without its layout or a system prompt. */
    public static final class PromptlessAuthActivity extends AuthActivity {

        @Override
        public void setContentView(int layout) {}

        @Override
        void startAuthentication() {}
    }

    private static final class TestPlugin extends NativeBiometric {

        final AppCompatActivity host = new AppCompatActivity();
        Intent launched;
        RuntimeException launchFailure;

        @Override
        public Context getContext() {
            return RuntimeEnvironment.getApplication();
        }

        @Override
        public AppCompatActivity getActivity() {
            return host;
        }

        @Override
        public void startActivityForResult(PluginCall call, Intent intent, String callbackName) {
            if (launchFailure != null) {
                throw launchFailure;
            }
            launched = intent;
        }
    }

    private static final class RecordingCall extends PluginCall {

        String rejection;

        RecordingCall() {
            super(null, "NativeBiometric", "callback", "verifyIdentity", new JSObject());
        }

        @Override
        public void reject(String message, String code, Exception exception, JSObject data) {
            rejection = message;
        }
    }
}
