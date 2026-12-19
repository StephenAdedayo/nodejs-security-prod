import { NextFunction, Response } from "express";
import { AuthenticatedRequest, AuthTokenPayload } from "../utils/type.js";
import jwt from 'jsonwebtoken'



export function requiredAccessAuth(
    req:AuthenticatedRequest,
    res:Response,
    next : NextFunction
){

    try {
        const accessToken = req.cookies?.['access_token']
         

        if(!accessToken){
            return res.status(401).json({message: "Unauthorized"})
            
        }



        
     
      const decoded = jwt.verify(accessToken, process.env.ACCESS_TOKEN_SECRET!,
) as AuthTokenPayload

    if (decoded.type !== "access") {
      return res.status(401).json({
        message: "Unauthorized",
      });

    }
                   console.log('passed');

    

    req.authUser = {
        userId : decoded.userId,
        role : decoded.role
    }

    next()

    } catch (error) {
        console.error("Auth error:", error instanceof Error ? error.message : error);
       return res.status(401).json({
      message: "Unauth User info",
    }); 
    }

}



export function requiredRole(role: "admin") {
  return (req: AuthenticatedRequest, res: Response, next: NextFunction) => {
    if (!req.authUser || req.authUser.role !== role) {
      return res.status(403).json({
        message: "Forbidden or you do not have access to this route",
      });
    }

    next();
  };
}
