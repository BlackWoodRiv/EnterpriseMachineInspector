namespace EMI.Application.Analysis;

public enum IisPoolAssignmentOutcome { Unavailable, Present, Absent, Ambiguous }
public enum IisAppPoolReadinessState { Unknown, Satisfied, Unsatisfied, NoExpectations, InvalidInput, LimitExceeded }

public readonly record struct IisExpectedPoolAssignment(Guid SiteKey, Guid PoolKey);

public readonly record struct IisPoolAssignmentObservation(
    Guid SiteKey, Guid PoolKey, IisPoolAssignmentOutcome Outcome);

public readonly record struct IisAppPoolReadinessResult(
    IisAppPoolReadinessState State, int Expected, int Satisfied, int Unsatisfied, int Missing, int Ambiguous, int Unavailable);

/// <summary>Evaluates explicit assignment expectations against supplied evidence only.</summary>
public static class IisAppPoolReadiness
{
    public const int MaximumExpectations = 1024;
    public const int MaximumObservations = 4096;

    /// <summary>
    /// An expectation passes only for one matching Present observation. Repeated matches are ambiguous.
    /// No match is missing, never evidence of absence. A single explicit Absent match is unsatisfied.
    /// The aggregate reports verified absence before uncertainty and exposes no endpoint identifiers.
    /// It does not assess live IIS or application availability.
    /// </summary>
    public static IisAppPoolReadinessResult Evaluate(
        IEnumerable<IisExpectedPoolAssignment> expected, IEnumerable<IisPoolAssignmentObservation> observations)
    {
        ArgumentNullException.ThrowIfNull(expected);
        ArgumentNullException.ThrowIfNull(observations);

        var keys = new HashSet<IisExpectedPoolAssignment>();
        foreach (var pair in expected)
        {
            if (keys.Count >= MaximumExpectations)
                return State(IisAppPoolReadinessState.LimitExceeded);
            if (pair.SiteKey == Guid.Empty || pair.PoolKey == Guid.Empty || !keys.Add(pair))
                return State(IisAppPoolReadinessState.InvalidInput);
        }

        var outcomes = new Dictionary<IisExpectedPoolAssignment, IisPoolAssignmentOutcome>();
        int seen = 0;
        foreach (var row in observations)
        {
            if (++seen > MaximumObservations)
                return State(IisAppPoolReadinessState.LimitExceeded);
            if (row.SiteKey == Guid.Empty || row.PoolKey == Guid.Empty || !Enum.IsDefined(row.Outcome))
                return State(IisAppPoolReadinessState.InvalidInput);

            var pair = new IisExpectedPoolAssignment(row.SiteKey, row.PoolKey);
            if (keys.Contains(pair) && !outcomes.TryAdd(pair, row.Outcome))
                outcomes[pair] = IisPoolAssignmentOutcome.Ambiguous;
        }

        int satisfied = 0, unsatisfied = 0, ambiguous = 0, unavailable = 0;
        foreach (var outcome in outcomes.Values)
        {
            switch (outcome)
            {
                case IisPoolAssignmentOutcome.Present: satisfied++; break;
                case IisPoolAssignmentOutcome.Absent: unsatisfied++; break;
                case IisPoolAssignmentOutcome.Ambiguous: ambiguous++; break;
                case IisPoolAssignmentOutcome.Unavailable: unavailable++; break;
            }
        }

        int missing = keys.Count - outcomes.Count;
        var state = keys.Count == 0 ? IisAppPoolReadinessState.NoExpectations
            : unsatisfied > 0 ? IisAppPoolReadinessState.Unsatisfied
            : satisfied == keys.Count ? IisAppPoolReadinessState.Satisfied
            : IisAppPoolReadinessState.Unknown;
        return new(state, keys.Count, satisfied, unsatisfied, missing, ambiguous, unavailable);
    }

    private static IisAppPoolReadinessResult State(IisAppPoolReadinessState state) => new(state, 0, 0, 0, 0, 0, 0);
}
