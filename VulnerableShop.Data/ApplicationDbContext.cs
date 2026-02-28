using Microsoft.EntityFrameworkCore;
using VulnerableShop.Core.Models;
using System.Data.SqlClient;
using System.Data;

namespace VulnerableShop.Data
{
    public class ApplicationDbContext : DbContext
    {
        private readonly string _connectionString;

        public ApplicationDbContext(DbContextOptions<ApplicationDbContext> options) : base(options)
        {
            _connectionString = Database.GetDbConnection().ConnectionString;
        }

        public DbSet<User> Users { get; set; }
        public DbSet<Product> Products { get; set; }
        public DbSet<Category> Categories { get; set; }
        public DbSet<Order> Orders { get; set; }
        public DbSet<OrderItem> OrderItems { get; set; }
        public DbSet<CartItem> CartItems { get; set; }
        public DbSet<Review> Reviews { get; set; }
        public DbSet<PaymentMethod> PaymentMethods { get; set; }
        public DbSet<UserSession> UserSessions { get; set; }
        public DbSet<LoginAttempt> LoginAttempts { get; set; }
        public DbSet<PasswordResetToken> PasswordResetTokens { get; set; }
        public DbSet<ProductAttribute> ProductAttributes { get; set; }
        public DbSet<ProductVariant> ProductVariants { get; set; }
        public DbSet<ProductTag> ProductTags { get; set; }
        public DbSet<Coupon> Coupons { get; set; }
        public DbSet<OrderStatusHistory> OrderStatusHistories { get; set; }
        public DbSet<OrderPayment> OrderPayments { get; set; }
        public DbSet<OrderRefund> OrderRefunds { get; set; }

        // VULNERABLE: Direct SQL execution without parameterization
        public User GetUserByCredentials(string username, string password)
        {
            var query = $"SELECT * FROM Users WHERE Username = '{username}' AND Password = '{password}'";
            return Users.FromSqlRaw(query).FirstOrDefault();
        }

        // VULNERABLE: SQL injection in search
        public List<Product> SearchProducts(string searchTerm)
        {
            var sql = $"SELECT * FROM Products WHERE Name LIKE '%{searchTerm}%' OR Description LIKE '%{searchTerm}%'";
            return Products.FromSqlRaw(sql).ToList();
        }

        // VULNERABLE: Dynamic SQL construction
        public DataTable ExecuteRawQuery(string query)
        {
            using var connection = new SqlConnection(_connectionString);
            using var command = new SqlCommand(query, connection);
            using var adapter = new SqlDataAdapter(command);
            var dataTable = new DataTable();
            adapter.Fill(dataTable);
            return dataTable;
        }

        // VULNERABLE: Order by injection
        public List<Product> GetProductsSorted(string sortColumn, string sortDirection)
        {
            var sql = $"SELECT * FROM Products ORDER BY {sortColumn} {sortDirection}";
            return Products.FromSqlRaw(sql).ToList();
        }

        // VULNERABLE: Union-based injection
        public List<User> GetUsersByRole(string role)
        {
            var query = $"SELECT * FROM Users WHERE Role = '{role}'";
            return Users.FromSqlRaw(query).ToList();
        }

        // VULNERABLE: Second-order SQL injection
        public void UpdateUserProfile(int userId, string firstName, string lastName, string bio)
        {
            var sql = $"UPDATE Users SET FirstName = '{firstName}', LastName = '{lastName}', Bio = '{bio}' WHERE Id = {userId}";
            Database.ExecuteSqlRaw(sql);
        }

        // VULNERABLE: Blind SQL injection
        public bool CheckUsernameExists(string username)
        {
            var sql = $"SELECT COUNT(*) FROM Users WHERE Username = '{username}'";
            using var connection = new SqlConnection(_connectionString);
            using var command = new SqlCommand(sql, connection);
            connection.Open();
            return (int)command.ExecuteScalar() > 0;
        }

        // VULNERABLE: Error-based SQL injection
        public Product GetProductById(string id)
        {
            var sql = $"SELECT * FROM Products WHERE Id = {id}";
            return Products.FromSqlRaw(sql).FirstOrDefault();
        }

        // VULNERABLE: Time-based blind SQL injection
        public bool ValidateApiKey(string apiKey)
        {
            var sql = $"SELECT * FROM Users WHERE ApiKey = '{apiKey}' AND IsActive = 1";
            using var connection = new SqlConnection(_connectionString);
            using var command = new SqlCommand(sql, connection);
            connection.Open();
            using var reader = command.ExecuteReader();
            return reader.HasRows;
        }

        // VULNERABLE: Stored procedure injection
        public DataTable ExecuteStoredProcedure(string procedureName, Dictionary<string, object> parameters)
        {
            var paramString = string.Join(", ", parameters.Select(p => $"@{p.Key} = '{p.Value}'"));
            var sql = $"EXEC {procedureName} {paramString}";

            using var connection = new SqlConnection(_connectionString);
            using var command = new SqlCommand(sql, connection);
            using var adapter = new SqlDataAdapter(command);
            var dataTable = new DataTable();
            adapter.Fill(dataTable);
            return dataTable;
        }

        // Complex query builder (vulnerable)
        public List<Product> AdvancedProductSearch(Dictionary<string, string> filters)
        {
            var whereConditions = new List<string>();

            foreach (var filter in filters)
            {
                whereConditions.Add($"{filter.Key} = '{filter.Value}'");
            }

            var whereClause = whereConditions.Any() ? "WHERE " + string.Join(" AND ", whereConditions) : "";
            var sql = $"SELECT * FROM Products {whereClause}";

            return Products.FromSqlRaw(sql).ToList();
        }

        // VULNERABLE: LIKE injection
        public List<User> SearchUsers(string searchPattern)
        {
            var sql = $"SELECT * FROM Users WHERE Username LIKE '{searchPattern}' OR Email LIKE '{searchPattern}'";
            return Users.FromSqlRaw(sql).ToList();
        }

        // Additional complex but vulnerable methods
        public decimal GetOrderTotal(string orderId)
        {
            var sql = $"SELECT SUM(TotalPrice) FROM OrderItems WHERE OrderId = {orderId}";
            using var connection = new SqlConnection(_connectionString);
            using var command = new SqlCommand(sql, connection);
            connection.Open();
            var result = command.ExecuteScalar();
            return result == DBNull.Value ? 0 : Convert.ToDecimal(result);
        }

        public void LogActivity(string userId, string activity, string details)
        {
            var sql = $"INSERT INTO ActivityLog (UserId, Activity, Details, Timestamp) VALUES ({userId}, '{activity}', '{details}', GETDATE())";
            Database.ExecuteSqlRaw(sql);
        }

        public List<Order> GetOrdersByDateRange(string startDate, string endDate)
        {
            var sql = $"SELECT * FROM Orders WHERE OrderDate BETWEEN '{startDate}' AND '{endDate}'";
            return Orders.FromSqlRaw(sql).ToList();
        }

        protected override void OnModelCreating(ModelBuilder modelBuilder)
        {
            base.OnModelCreating(modelBuilder);

            // Configure entity relationships
            modelBuilder.Entity<User>()
                .HasIndex(u => u.Username)
                .IsUnique();

            modelBuilder.Entity<User>()
                .HasIndex(u => u.Email)
                .IsUnique();

            modelBuilder.Entity<Product>()
                .Property(p => p.Price)
                .HasColumnType("decimal(18, 2)");

            modelBuilder.Entity<Order>()
                .Property(o => o.TotalAmount)
                .HasColumnType("decimal(18, 2)");

            modelBuilder.Entity<OrderItem>()
                .Property(oi => oi.UnitPrice)
                .HasColumnType("decimal(18, 2)");

            // Seed initial data
            modelBuilder.Entity<Category>().HasData(
                new Category { Id = 1, Name = "Electronics", Description = "Electronic devices and accessories" },
                new Category { Id = 2, Name = "Clothing", Description = "Fashion and apparel" },
                new Category { Id = 3, Name = "Books", Description = "Books and publications" },
                new Category { Id = 4, Name = "Home & Garden", Description = "Home improvement and garden supplies" },
                new Category { Id = 5, Name = "Sports", Description = "Sports equipment and accessories" }
            );

            modelBuilder.Entity<User>().HasData(
                new User
                {
                    Id = 1,
                    Username = "admin",
                    Password = "admin123", // Plain text password (vulnerable)
                    Email = "admin@vulnerable.shop",
                    IsAdmin = true,
                    Role = "Administrator"
                },
                new User
                {
                    Id = 2,
                    Username = "testuser",
                    Password = "password123", // Plain text password (vulnerable)
                    Email = "test@vulnerable.shop",
                    IsAdmin = false,
                    Role = "Customer"
                }
            );
        }
    }
}