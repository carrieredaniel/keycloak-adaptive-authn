package io.github.mabartos.level;

import org.junit.jupiter.api.Test;

import static io.github.mabartos.spi.level.SimpleRiskLevels.HIGH;
import static io.github.mabartos.spi.level.SimpleRiskLevels.LOW;
import static io.github.mabartos.spi.level.SimpleRiskLevels.MEDIUM;
import static org.hamcrest.CoreMatchers.is;
import static org.hamcrest.MatcherAssert.assertThat;

class RiskLevelConditionTest {

    @Test
    void shiftsForeignLowToMedium() {
        assertThat(RiskLevelCondition.shiftSimpleLevelForForeignCountry(LOW), is(MEDIUM));
    }

    @Test
    void shiftsForeignMediumToHigh() {
        assertThat(RiskLevelCondition.shiftSimpleLevelForForeignCountry(MEDIUM), is(HIGH));
    }

    @Test
    void capsForeignHighAtHigh() {
        assertThat(RiskLevelCondition.shiftSimpleLevelForForeignCountry(HIGH), is(HIGH));
    }
}
