namespace EMI.Domain;

/// <summary>One-based location in the inspected source. A null location means the position was not established.
/// Columns are explicitly identified as UTF-8 bytes or XML reader characters; line-only evidence has no column.</summary>
public sealed record ConfigurationEvidenceLocation(long Line, long? Column = null, string? ColumnUnit = null);
