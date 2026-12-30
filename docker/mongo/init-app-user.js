db = db.getSiblingDB(process.env.MONGO_DB);
db.createRole({
  role: "vulnforgeSchemaManager",
  privileges: [
    {
      resource: { db: process.env.MONGO_DB, collection: "" },
      actions: ["collMod"]
    }
  ],
  roles: []
});
db.createUser({
  user: process.env.MONGO_APP_USERNAME,
  pwd: process.env.MONGO_APP_PASSWORD,
  roles: ["readWrite", "vulnforgeSchemaManager"]
});
