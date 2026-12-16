using KryvnixAntivirus.Desktop.Data.Entities;
using Microsoft.EntityFrameworkCore;

namespace KryvnixAntivirus.Desktop.Data;

/// <summary>
/// Entity Framework Core DbContext for the Desktop Agent local SQLite database.
/// Maps all 11 endpoint tables with explicit Foreign Key relationships for LINQ to Entities &amp; Eager Loading.
/// </summary>
public sealed class KryvnixLocalDbContext : DbContext
{
    private readonly string _connectionString;

    public KryvnixLocalDbContext(string connectionString)
    {
        _connectionString = connectionString;
    }

    public KryvnixLocalDbContext(DbContextOptions<KryvnixLocalDbContext> options) : base(options)
    {
        _connectionString = string.Empty;
    }

    public DbSet<MalwareSignatureEntity> MalwareSignatures => Set<MalwareSignatureEntity>();
    public DbSet<YaraRuleEntity> YaraRules => Set<YaraRuleEntity>();
    public DbSet<ScanSessionEntity> ScanSessions => Set<ScanSessionEntity>();
    public DbSet<DetectionEntity> Detections => Set<DetectionEntity>();
    public DbSet<QuarantineItemEntity> QuarantineItems => Set<QuarantineItemEntity>();
    public DbSet<ActivityEventEntity> ActivityEvents => Set<ActivityEventEntity>();
    public DbSet<ExclusionEntity> Exclusions => Set<ExclusionEntity>();
    public DbSet<UpdateHistoryEntity> UpdateHistory => Set<UpdateHistoryEntity>();
    public DbSet<AppSettingEntity> AppSettings => Set<AppSettingEntity>();
    public DbSet<SyncQueueEntity> SyncQueue => Set<SyncQueueEntity>();
    public DbSet<LocalUserEntity> LocalUsers => Set<LocalUserEntity>();

    protected override void OnConfiguring(DbContextOptionsBuilder optionsBuilder)
    {
        if (!optionsBuilder.IsConfigured && !string.IsNullOrWhiteSpace(_connectionString))
        {
            optionsBuilder.UseSqlite(_connectionString);
        }
    }

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        modelBuilder.Entity<MalwareSignatureEntity>()
            .HasIndex(e => e.Sha256)
            .IsUnique();

        modelBuilder.Entity<YaraRuleEntity>()
            .HasIndex(e => e.RuleName)
            .IsUnique();

        modelBuilder.Entity<ExclusionEntity>()
            .HasIndex(e => e.Value)
            .IsUnique();

        modelBuilder.Entity<LocalUserEntity>()
            .HasIndex(e => e.Username)
            .IsUnique();

        modelBuilder.Entity<LocalUserEntity>()
            .HasIndex(e => e.Email)
            .IsUnique();

        // Explicit 1-N Foreign Key: ScanSession -> Detections (ON DELETE SET NULL)
        modelBuilder.Entity<DetectionEntity>()
            .HasOne(d => d.ScanSession)
            .WithMany(s => s.Detections)
            .HasForeignKey(d => d.ScanSessionId)
            .OnDelete(DeleteBehavior.SetNull);
    }
}
