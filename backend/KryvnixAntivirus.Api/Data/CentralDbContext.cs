using KryvnixAntivirus.Api.Entities;
using Microsoft.EntityFrameworkCore;

namespace KryvnixAntivirus.Api.Data;

/// <summary>
/// Data Access Layer (DAL) — Entity Framework Core DbContext for the Central Management Backend.
/// Enforces real Foreign Key relationships between Devices, Detections, and RemoteCommands.
/// </summary>
public sealed class CentralDbContext : DbContext
{
    public CentralDbContext(DbContextOptions<CentralDbContext> options) : base(options)
    {
    }

    public DbSet<ApiUserEntity> Users => Set<ApiUserEntity>();
    public DbSet<DeviceEntity> Devices => Set<DeviceEntity>();
    public DbSet<SignatureEntity> Signatures => Set<SignatureEntity>();
    public DbSet<YaraRuleEntity> YaraRules => Set<YaraRuleEntity>();
    public DbSet<DetectionEntity> Detections => Set<DetectionEntity>();
    public DbSet<AuditLogEntity> AuditLogs => Set<AuditLogEntity>();
    public DbSet<RemoteCommandEntity> RemoteCommands => Set<RemoteCommandEntity>();

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        modelBuilder.Entity<ApiUserEntity>().HasIndex(u => u.Username).IsUnique();
        modelBuilder.Entity<ApiUserEntity>().HasIndex(u => u.Email).IsUnique();
        modelBuilder.Entity<SignatureEntity>().HasIndex(s => s.Sha256).IsUnique();
        modelBuilder.Entity<YaraRuleEntity>().HasIndex(y => y.RuleName).IsUnique();

        // Explicit 1-N Foreign Keys (ON DELETE CASCADE)
        modelBuilder.Entity<DetectionEntity>()
            .HasOne(d => d.Device)
            .WithMany(dev => dev.Detections)
            .HasForeignKey(d => d.DeviceId)
            .OnDelete(DeleteBehavior.Cascade);

        modelBuilder.Entity<RemoteCommandEntity>()
            .HasOne(rc => rc.Device)
            .WithMany(dev => dev.RemoteCommands)
            .HasForeignKey(rc => rc.DeviceId)
            .OnDelete(DeleteBehavior.Cascade);
    }
}
