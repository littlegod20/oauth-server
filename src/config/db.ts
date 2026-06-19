import { Pool } from "pg"

let pool:Pool

export const connectDB = async () =>{
     pool = new Pool({
        connectionString: process.env.DATABASE_URL
    })

    try {
        const client = await pool.connect()
        console.log("Connected to the database")
        client.release()
    } catch (error) {
        console.error("Error connecting to the database", error)
        process.exit(1)
    }
}

export const getPool = () =>{
    if(!pool){
        throw new Error("Database not connected")
    }
    return pool
}