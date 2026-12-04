package core

import "time"

// ReportBounds is an inclusive range of UTC timestamps in the same format as the database.
type ReportBounds struct{ Since, Until string }

// ReadReportBounds reads the optional bounds used by lists and their exports.
func ReadReportBounds(c *Ctx) (ReportBounds, error) {
	since, err := c.QueryMoment("since")
	if err != nil {
		return ReportBounds{}, err
	}
	until, err := c.QueryMoment("until")
	if err != nil {
		return ReportBounds{}, err
	}
	if since != "" && until != "" && since > until {
		return ReportBounds{}, reportBoundsError("Конец периода должен быть не раньше его начала")
	}
	return ReportBounds{Since: since, Until: until}, nil
}

// SQL applies the bounds to a report timestamp column. The caller supplies the column from its fixed query.
func (b ReportBounds) SQL(column string) (string, []any) {
	where, args := "", []any{}
	if b.Since != "" {
		where += " AND " + column + ">=?"
		args = append(args, startBound(b.Since))
	}
	if b.Until != "" {
		where += " AND " + column + "<=?"
		args = append(args, b.Until)
	}
	return where, args
}

// CalendarReportBounds starts at midnight on the first day in the organization's calendar and ends at clock.
func CalendarReportBounds(clock time.Time, days int, zone *time.Location) ReportBounds {
	return ReportBounds{Since: Stamp(dayStart(clock.In(zone)).AddDate(0, 0, -(days - 1))), Until: Stamp(clock)}
}

// SelectedReportBounds uses the default calendar period unless a caller supplied explicit bounds.
func SelectedReportBounds(c *Ctx, clock time.Time, days, maximum int, zone *time.Location) (ReportBounds, time.Time, int, error) {
	period := CalendarReportBounds(clock, days, zone)
	requested, err := ReadReportBounds(c)
	if err != nil {
		return ReportBounds{}, time.Time{}, 0, err
	}
	if requested.Since != "" {
		period.Since = requested.Since
	}
	if requested.Until != "" {
		period.Until = requested.Until
	}
	first, count := period.Dates(zone)
	if period.Since > period.Until || count < 1 || count > maximum {
		return ReportBounds{}, time.Time{}, 0, reportBoundsError("Период выходит за допустимые календарные границы")
	}
	return period, first, count, nil
}

func reportBoundsError(message string) error {
	return &Error{Status: 422, Detail: []M{{"loc": []string{"query", "until"}, "msg": message, "type": "value_error"}}}
}

// Dates returns the first date and the number of local dates touched by a complete report period.
func (b ReportBounds) Dates(zone *time.Location) (time.Time, int) {
	since, _ := ParseTime(b.Since)
	until, _ := ParseTime(b.Until)
	first := dayStart(since.In(zone))
	return first, int(dayStart(until.In(zone)).Sub(first)/(24*time.Hour)) + 1
}

func dayStart(value time.Time) time.Time {
	return time.Date(value.Year(), value.Month(), value.Day(), 0, 0, 0, 0, value.Location())
}
