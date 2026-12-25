package com.qualys.plugins.wasPlugin;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.not;
import static org.hamcrest.Matchers.notNullValue;

import hudson.model.FreeStyleProject;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.regex.Pattern;
import org.htmlunit.html.HtmlForm;
import org.htmlunit.html.HtmlPage;
import org.junit.jupiter.api.Test;
import org.jvnet.hudson.test.JenkinsRule;
import org.jvnet.hudson.test.junit.jupiter.WithJenkins;

@WithJenkins
class CspCompatibilityTest {

    private static final Pattern INLINE_SCRIPT_PATTERN =
            Pattern.compile("<script(?![^>]*\\bsrc=)[^>]*>", Pattern.CASE_INSENSITIVE);
    private static final Pattern INLINE_HANDLER_PATTERN =
            Pattern.compile("\\son[a-z]+\\s*=", Pattern.CASE_INSENSITIVE);

    @Test
    void notifierConfigRendersAndTogglesWithoutInlineScripts(JenkinsRule j) throws Exception {
        FreeStyleProject project = j.createFreeStyleProject("was-csp-test");
        WASScanNotifier notifier = new WASScanNotifier();
        notifier.setPlatform("US_PLATFORM_1");
        notifier.setAuthRecord("useDefault");
        notifier.setOptionProfile("useDefault");
        notifier.setCancelOptions("none");
        project.getPublishersList().add(notifier);

        try (JenkinsRule.WebClient webClient = j.createWebClient()) {
            HtmlPage configurePage = webClient.getPage(project, "configure");
            webClient.waitForBackgroundJavaScript(2000);
            HtmlForm configForm = configurePage.getFormByName("config");

            assertThat(configForm.getInputByName("_.apiServer").isDisplayed(), is(false));
            assertThat(configurePage.getHtmlElementById("authRecordIdDiv").isDisplayed(), is(false));
            assertThat(configurePage.getHtmlElementById("profileNameDiv").isDisplayed(), is(false));
            assertThat(configurePage.getHtmlElementById("hoursDiv").isDisplayed(), is(false));

            configurePage.executeJavaScript(
                    "var scope = document.querySelector('.qualys-was-notifier-config').closest('[descriptorid], form');"
                            + "function trigger(id, val) {"
                            + "  var sel = scope.querySelector('#' + id);"
                            + "  sel.options[sel.options.length] = new Option(val, val);"
                            + "  sel.value = val;"
                            + "  sel.dispatchEvent(new Event('change'));"
                            + "}"
                            + "trigger('platform', 'PCP');"
                            + "trigger('authRecord', 'other');"
                            + "trigger('optionProfile', 'other');"
                            + "trigger('cancelOptions', 'xhours');");

            assertThat(configForm.getInputByName("_.apiServer").isDisplayed(), is(true));
            assertThat(configurePage.getHtmlElementById("authRecordIdDiv").isDisplayed(), is(true));
            assertThat(configurePage.getHtmlElementById("profileNameDiv").isDisplayed(), is(true));
            assertThat(configurePage.getHtmlElementById("hoursDiv").isDisplayed(), is(true));
        }
    }

    @Test
    void jellyViewsContainNoInlineScriptsOrEventHandlers(JenkinsRule j) throws Exception {
        List<String> resourcePaths = List.of(
                "/com/qualys/plugins/wasPlugin/WASScanBuildStep/config.jelly",
                "/com/qualys/plugins/wasPlugin/WASScanNotifier/config.jelly",
                "/com/qualys/plugins/wasPlugin/report/ReportAction/index.jelly",
                "/com/qualys/plugins/wasPlugin/WASScanBuildStep/config.js",
                "/com/qualys/plugins/wasPlugin/WASScanNotifier/config.js");

        for (String path : resourcePaths) {
            try (InputStream stream = WASScanBuildStep.class.getResourceAsStream(path)) {
                assertThat("Missing resource " + path, stream, is(notNullValue()));
                if (path.endsWith(".jelly")) {
                    String content = new String(stream.readAllBytes(), StandardCharsets.UTF_8);
                    assertThat("Found inline <script> in " + path, INLINE_SCRIPT_PATTERN.matcher(content).find(), is(false));
                    assertThat("Found inline event handler in " + path, INLINE_HANDLER_PATTERN.matcher(content).find(), is(false));
                    assertThat("Found st:bind in " + path, content, not(containsString("st:bind")));
                }
            }
        }
        assertThat(j.jenkins.getDescriptorOrDie(WASScanNotifier.class), is(notNullValue()));
        assertThat(j.jenkins.getDescriptorOrDie(WASScanBuildStep.class), is(notNullValue()));
    }
}
