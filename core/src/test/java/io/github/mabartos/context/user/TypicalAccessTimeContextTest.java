package io.github.mabartos.context.user;

import io.github.mabartos.evaluator.login.CircularEwmaProfile;
import org.junit.jupiter.api.Test;

import static org.hamcrest.CoreMatchers.is;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.closeTo;

class TypicalAccessTimeContextTest {

    @Test
    void copiedProfileCanBeUpdatedWithoutMutatingEvaluatedProfile() {
        CircularEwmaProfile evaluatedProfile = new CircularEwmaProfile(0.15);
        evaluatedProfile.update(8);
        double evaluatedMeanSin = evaluatedProfile.getMeanSin();
        double evaluatedMeanCos = evaluatedProfile.getMeanCos();

        CircularEwmaProfile loginProfile = TypicalAccessTimeContext.copyProfile(evaluatedProfile);
        loginProfile.update(14);

        assertThat(evaluatedProfile.getMeanSin(), closeTo(evaluatedMeanSin, 0.000001));
        assertThat(evaluatedProfile.getMeanCos(), closeTo(evaluatedMeanCos, 0.000001));
        assertThat(loginProfile.getMeanSin() == evaluatedMeanSin, is(false));
        assertThat(loginProfile.getMeanCos() == evaluatedMeanCos, is(false));
    }
}
