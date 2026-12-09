package catalog

// ErrJourneyTitle is the reason a journey.yaml with a `title` key is refused, for the tests of
// package catalog_test that match it with errors.Is (ADR-0057 V24-a).
var ErrJourneyTitle = errJourneyTitle
